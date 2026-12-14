use crate::engine::{PatchSubmission, SumexEngine};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use sumex_core::Stage;
use sumex_core::cas::unix_now_ms;
use sumex_dsl::evaluate_pipeline_ts;
use sumex_policy::AuditActor;
use tokio::sync::{Mutex, RwLock};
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
struct CronField {
    allowed: Vec<bool>,
    offset: u8,
    is_wildcard: bool,
}

impl CronField {
    fn parse(expr: &str, min: u8, max: u8, wrap_seven_to_zero: bool) -> Result<Self> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            anyhow::bail!("empty cron field");
        }
        let is_wildcard = trimmed == "*";
        let size = (max - min + 1) as usize;
        let mut allowed = vec![false; size];
        let max_input = if wrap_seven_to_zero { 7 } else { max };

        for part in trimmed.split(',') {
            let part = part.trim();
            if part.is_empty() {
                anyhow::bail!("empty list item in cron field '{expr}'");
            }
            let (range_part, step) = if let Some((lhs, rhs)) = part.split_once('/') {
                let s: u8 = rhs
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid cron step '{rhs}'"))?;
                if s == 0 {
                    anyhow::bail!("cron step must be > 0 in '{expr}'");
                }
                (lhs.trim(), s)
            } else {
                (part, 1u8)
            };

            let (start, end) = if range_part == "*" {
                (min, max_input)
            } else if let Some((s_str, e_str)) = range_part.split_once('-') {
                let s: u8 = s_str
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid range start '{s_str}'"))?;
                let e: u8 = e_str
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid range end '{e_str}'"))?;
                if s > e {
                    anyhow::bail!("cron range start > end in '{expr}'");
                }
                (s, e)
            } else {
                let v: u8 = range_part
                    .parse()
                    .with_context(|| format!("invalid cron value '{range_part}'"))?;
                (v, if part.contains('/') { max_input } else { v })
            };

            if start < min || end > max_input {
                anyhow::bail!("cron value out of range {min}..={max_input} in '{expr}'");
            }

            let mut v = start;
            while v <= end {
                let normalized = if wrap_seven_to_zero && v == 7 { 0 } else { v };
                allowed[(normalized - min) as usize] = true;
                match v.checked_add(step) {
                    Some(next) if next > v => v = next,
                    _ => break,
                }
            }
        }

        Ok(Self {
            allowed,
            offset: min,
            is_wildcard,
        })
    }

    fn contains(&self, value: u8) -> bool {
        if value < self.offset {
            return false;
        }
        self.allowed
            .get((value - self.offset) as usize)
            .copied()
            .unwrap_or(false)
    }
}

/// Standard 5-field UTC cron schedule (`minute hour dom month dow`).
#[derive(Debug, Clone)]
pub struct CronSchedule {
    minute: CronField,
    hour: CronField,
    day_of_month: CronField,
    month: CronField,
    day_of_week: CronField,
}

impl CronSchedule {
    /// Parses a 5-field UTC cron expression (e.g. `*/15 3 * * 1-5`).
    pub fn parse(expr: &str) -> Result<Self> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            anyhow::bail!(
                "expected 5-field cron expression ('min hour dom month dow'), got {}",
                fields.len()
            );
        }
        Ok(Self {
            minute: CronField::parse(fields[0], 0, 59, false)?,
            hour: CronField::parse(fields[1], 0, 23, false)?,
            day_of_month: CronField::parse(fields[2], 1, 31, false)?,
            month: CronField::parse(fields[3], 1, 12, false)?,
            day_of_week: CronField::parse(fields[4], 0, 6, true)?,
        })
    }

    /// Returns `true` when `unix_secs` falls within a UTC minute matching this schedule.
    pub fn matches_unix_secs(&self, unix_secs: u64) -> bool {
        let total_mins = unix_secs / 60;
        let minute = (total_mins % 60) as u8;
        let total_hours = total_mins / 60;
        let hour = (total_hours % 24) as u8;
        let days = (total_hours / 24) as i64;
        // Unix epoch 1970-01-01 was a Thursday (4 where 0 = Sunday)
        let weekday = (days + 4).rem_euclid(7) as u8;
        let (_, month, day) = civil_from_days(days);

        if !self.minute.contains(minute) || !self.hour.contains(hour) || !self.month.contains(month)
        {
            return false;
        }

        let dom_match = self.day_of_month.contains(day);
        let dow_match = self.day_of_week.contains(weekday);
        if !self.day_of_month.is_wildcard && !self.day_of_week.is_wildcard {
            dom_match || dow_match
        } else {
            dom_match && dow_match
        }
    }
}

/// Converts days since 1970-01-01 to proleptic Gregorian `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u8, d as u8)
}

#[derive(Debug, Clone)]
struct ScheduledTarget {
    key: String,
    repo_id: String,
    repo_path: PathBuf,
    base_commit: String,
    pipeline_ts: String,
}

/// Background scheduler executing `.sumex/pipeline.ts` pipelines with `schedule` blocks.
pub struct PipelineScheduler {
    engine: Arc<SumexEngine>,
    repo_root: Option<PathBuf>,
    mirrors_dir: Option<PathBuf>,
    last_cron_minute: Mutex<HashMap<String, u64>>,
    last_interval_secs: Mutex<HashMap<String, u64>>,
    pub telemetry: RwLock<SchedulerTelemetry>,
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
            last_cron_minute: Mutex::new(HashMap::new()),
            last_interval_secs: Mutex::new(HashMap::new()),
            telemetry: RwLock::new(SchedulerTelemetry::default()),
        }
    }

    /// Spawns the background scheduler loop (no-op when `tick_secs == 0`).
    pub fn spawn(self: Arc<Self>, tick_secs: u64) {
        if tick_secs == 0 {
            return;
        }
        tokio::spawn(async move {
            info!(tick_secs, "starting Sumex pipeline cron scheduler");
            let mut ticker = tokio::time::interval(Duration::from_secs(tick_secs));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let now_secs = unix_now_ms() / 1000;
                if let Err(e) = self.tick_at(now_secs).await {
                    warn!(error = %e, "pipeline scheduler tick failed");
                }
            }
        });
    }

    /// Evaluates all discovered pipelines at `now_unix_secs` and triggers due scheduled runs.
    pub async fn tick_at(&self, now_unix_secs: u64) -> Result<usize> {
        {
            let mut t = self.telemetry.write().await;
            t.total_ticks += 1;
            t.last_tick_unix_ms = now_unix_secs * 1000;
        }

        let targets = self.discover_targets();
        let mut launched = 0usize;

        for target in targets {
            let dag = match evaluate_pipeline_ts(&target.pipeline_ts) {
                Ok(d) => d,
                Err(e) => {
                    warn!(repo = %target.repo_id, error = %e, "skipping scheduled check due to invalid pipeline.ts");
                    continue;
                }
            };
            let Some(sched) = &dag.schedule else {
                continue;
            };

            let due = if let Some(cron_expr) = &sched.cron {
                match CronSchedule::parse(cron_expr) {
                    Ok(cron) => {
                        let minute_slot = now_unix_secs / 60;
                        if cron.matches_unix_secs(now_unix_secs) {
                            let mut seen = self.last_cron_minute.lock().await;
                            if seen.get(&target.key) == Some(&minute_slot) {
                                false
                            } else {
                                seen.insert(target.key.clone(), minute_slot);
                                true
                            }
                        } else {
                            false
                        }
                    }
                    Err(e) => {
                        warn!(repo = %target.repo_id, cron = %cron_expr, error = %e, "invalid cron schedule in pipeline.ts");
                        false
                    }
                }
            } else if let Some(interval) = sched.interval_secs.filter(|&i| i > 0) {
                let mut seen = self.last_interval_secs.lock().await;
                let is_due = seen
                    .get(&target.key)
                    .map(|prev| now_unix_secs.saturating_sub(*prev) >= interval)
                    .unwrap_or(true);
                if is_due {
                    seen.insert(target.key.clone(), now_unix_secs);
                    true
                } else {
                    false
                }
            } else {
                false
            };

            if !due {
                continue;
            }

            let stages = if dag.steps.iter().any(|s| s.stage == Stage::Scheduled) {
                vec![Stage::Scheduled]
            } else {
                vec![Stage::PrePr]
            };

            info!(
                repo = %target.repo_id,
                pipeline = %dag.name,
                ?stages,
                "triggering scheduled pipeline run"
            );

            match self
                .engine
                .execute_patch_in_dir(
                    PatchSubmission {
                        repo_id: target.repo_id.clone(),
                        base_commit: target.base_commit.clone(),
                        unified_diff: String::new(),
                        extra_files: vec![],
                        actor: AuditActor {
                            kind: "SYSTEM".into(),
                            identity: "sumex-scheduler".into(),
                            model_name: None,
                            model_version: None,
                            session_id: Some(format!("cron-{}-{now_unix_secs}", target.key)),
                            origin_ref: Some("schedule".into()),
                        },
                        target_steps: vec![],
                        stages,
                        speculative_queue: false,
                        preapplied_diff: false,
                    },
                    target.repo_path,
                )
                .await
            {
                Ok(res) => {
                    launched += 1;
                    let mut t = self.telemetry.write().await;
                    t.triggered_runs += 1;
                    t.recent_runs.push(ScheduledRunRecord {
                        repo_id: target.repo_id,
                        pipeline_name: dag.name,
                        run_id: res.run_id,
                        state: res.state,
                        triggered_at_unix_ms: now_unix_secs * 1000,
                        latency_ms: res.patch_to_feedback_ms,
                    });
                    if t.recent_runs.len() > MAX_RECENT_RUNS {
                        let excess = t.recent_runs.len() - MAX_RECENT_RUNS;
                        t.recent_runs.drain(..excess);
                    }
                }
                Err(e) => {
                    warn!(repo = %target.repo_id, error = %e, "scheduled run execution failed");
                }
            }
        }

        Ok(launched)
    }

    fn discover_targets(&self) -> Vec<ScheduledTarget> {
        let mut targets = Vec::new();
        let mut seen_names = HashSet::new();

        if let Some(root) = &self.repo_root {
            let direct = root.join(".sumex").join("pipeline.ts");
            if direct.exists()
                && let Ok(ts) = std::fs::read_to_string(&direct)
            {
                let key = root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("root")
                    .to_string();
                seen_names.insert(key.clone());
                targets.push(ScheduledTarget {
                    key,
                    repo_id: root.to_string_lossy().to_string(),
                    repo_path: root.clone(),
                    base_commit: git_rev_parse_head(root),
                    pipeline_ts: ts,
                });
            } else if let Ok(entries) = std::fs::read_dir(root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let p = path.join(".sumex").join("pipeline.ts");
                    if p.exists()
                        && let Ok(ts) = std::fs::read_to_string(&p)
                        && let Some(name) = path.file_name().and_then(|n| n.to_str())
                    {
                        seen_names.insert(name.to_string());
                        targets.push(ScheduledTarget {
                            key: name.to_string(),
                            repo_id: path.to_string_lossy().to_string(),
                            repo_path: path.clone(),
                            base_commit: git_rev_parse_head(&path),
                            pipeline_ts: ts,
                        });
                    }
                }
            }
        }

        if let Some(mirrors) = &self.mirrors_dir
            && let Ok(entries) = std::fs::read_dir(mirrors)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Some(slug) = dir_name.strip_suffix(".git") else {
                    continue;
                };
                let short_name = slug.split("__").last().unwrap_or(slug);
                if seen_names.contains(short_name) || seen_names.contains(slug) {
                    continue;
                }
                if let Some(ts) = git_show_head_pipeline(&path) {
                    seen_names.insert(slug.to_string());
                    targets.push(ScheduledTarget {
                        key: slug.to_string(),
                        repo_id: path.to_string_lossy().to_string(),
                        repo_path: path.clone(),
                        base_commit: git_rev_parse_head(&path),
                        pipeline_ts: ts,
                    });
                }
            }
        }

        targets
    }
}

fn git_rev_parse_head(repo_dir: &Path) -> String {
    Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_dir)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "HEAD".to_string())
}

fn git_show_head_pipeline(repo_dir: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["show", "HEAD:.sumex/pipeline.ts"])
        .current_dir(repo_dir)
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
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
        let (_, m, d) = civil_from_days(20_527);
        assert_eq!((m, d), (3, 15));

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

        // Same UTC minute (+25s): cron must not re-fire, interval (600s) not yet due
        assert_eq!(scheduler.tick_at(ts + 25).await.unwrap(), 0);

        // +650s: interval triggers again, cron does not (hour 04:41)
        assert_eq!(scheduler.tick_at(ts + 650).await.unwrap(), 1);

        let telemetry = scheduler.telemetry.read().await.clone();
        assert_eq!(telemetry.total_ticks, 3);
        assert_eq!(telemetry.triggered_runs, 3);
        assert_eq!(telemetry.recent_runs.len(), 3);
        assert!(telemetry.recent_runs.iter().all(|r| r.state == "PASSED"));
    }
}
