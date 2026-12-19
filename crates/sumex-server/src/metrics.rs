// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use sumex_core::FinOpsSummary;

const PATCH_TO_FEEDBACK_BOUNDS: &[f64] = &[
    10.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0, 60000.0,
];
const COMPRESSION_RATIO_BOUNDS: &[f64] = &[0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 1.0];
const CONVERGENCE_LOOPS_BOUNDS: &[f64] = &[1.0, 2.0, 3.0, 5.0, 8.0, 13.0];

/// Metrics fields recorded for a single completed pipeline run.
#[derive(Debug, Clone, Copy)]
pub struct RunMetricsRecord<'a> {
    pub state: &'a str,
    pub patch_to_feedback_ms: u64,
    pub tokens_saved: u64,
    pub compute_vcpu_ms: u64,
    pub exact_hits: u64,
    pub ast_hits: u64,
    pub misses: u64,
}

/// Manages the process-wide OpenTelemetry `SdkMeterProvider` lifecycle and flushes metrics on shutdown.
pub struct TelemetryGuard {
    provider: SdkMeterProvider,
    shutdown_called: AtomicBool,
}

impl TelemetryGuard {
    /// Forces collection and export of all pending OpenTelemetry metrics.
    pub fn force_flush(&self) -> Result<()> {
        self.provider
            .force_flush()
            .map_err(|e| anyhow::anyhow!("failed to flush OTel meter provider: {e}"))
    }

    /// Flushes remaining metrics and shuts down the `SdkMeterProvider` idempotently.
    pub fn shutdown(&self) -> Result<()> {
        if self.shutdown_called.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        match self.provider.shutdown() {
            Ok(()) | Err(opentelemetry_sdk::error::OTelSdkError::AlreadyShutdown) => Ok(()),
            Err(e) => Err(anyhow::anyhow!(
                "failed to shut down OTel meter provider: {e}"
            )),
        }
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Normalizes an OTLP base endpoint URL to target the `/v1/metrics` ingestion path.
pub fn normalize_otlp_metrics_endpoint(endpoint: &str) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.ends_with("/v1/metrics") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/metrics")
    }
}

/// Validates an OTLP HTTP base endpoint URL and normalizes it to target `/v1/metrics`.
pub fn validate_otlp_endpoint(endpoint: &str) -> Result<String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        anyhow::bail!("--otlp-endpoint must not be empty");
    }
    let url = reqwest::Url::parse(trimmed).context("invalid --otlp-endpoint URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        anyhow::bail!(
            "--otlp-endpoint scheme '{}' is not allowed; expected http or https",
            url.scheme()
        );
    }
    if url.host_str().is_none_or(str::is_empty) {
        anyhow::bail!("--otlp-endpoint must include a non-empty host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("--otlp-endpoint must not contain embedded credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        anyhow::bail!("--otlp-endpoint must not contain query parameters or fragments");
    }
    Ok(normalize_otlp_metrics_endpoint(trimmed))
}

/// Initializes the global OpenTelemetry `SdkMeterProvider`, optionally attaching an OTLP HTTP/protobuf periodic exporter.
pub fn init_otel_metrics(otlp_endpoint: Option<&str>) -> Result<TelemetryGuard> {
    let resource = Resource::builder()
        .with_service_name("sumex-server")
        .build();

    let mut builder = SdkMeterProvider::builder().with_resource(resource);
    if let Some(ep) = otlp_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
        let metrics_url = validate_otlp_endpoint(ep)?;
        let exporter = opentelemetry_otlp::MetricExporter::builder()
            .with_http()
            .with_endpoint(metrics_url)
            .build()
            .context("failed to build OTLP HTTP metric exporter")?;
        builder = builder.with_periodic_exporter(exporter);
    }

    let provider = builder.build();
    opentelemetry::global::set_meter_provider(provider.clone());

    Ok(TelemetryGuard {
        provider,
        shutdown_called: AtomicBool::new(false),
    })
}

/// Thread-safe fixed-bucket histogram supporting consistent Prometheus cumulative bucket exposition.
pub struct FixedHistogram {
    bounds: &'static [f64],
    state: Mutex<FixedHistogramState>,
}

struct FixedHistogramState {
    buckets: Vec<u64>,
    count: u64,
    sum: f64,
}

impl FixedHistogram {
    pub fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            state: Mutex::new(FixedHistogramState {
                buckets: vec![0; bounds.len()],
                count: 0,
                sum: 0.0,
            }),
        }
    }

    pub fn observe(&self, value: f64) {
        if !value.is_finite() || value < 0.0 {
            return;
        }
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (bound, bucket) in self.bounds.iter().zip(st.buckets.iter_mut()) {
            if value <= *bound {
                *bucket = bucket.saturating_add(1);
                break;
            }
        }
        st.count = st.count.saturating_add(1);
        st.sum += value;
    }

    pub fn snapshot(&self) -> (Vec<(f64, u64)>, u64, f64) {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut cumulative = 0u64;
        let mut out = Vec::with_capacity(self.bounds.len());
        for (bound, bucket) in self.bounds.iter().zip(st.buckets.iter()) {
            cumulative = cumulative.saturating_add(*bucket);
            out.push((*bound, cumulative));
        }
        (out, st.count, st.sum)
    }
}

/// Thread-safe metrics registry exporting live Prometheus counters, histograms, and persistent SQLite FinOps gauges.
pub struct MetricsRegistry {
    runs_passed: AtomicU64,
    runs_failed: AtomicU64,
    runs_blocked: AtomicU64,
    runs_other: Mutex<BTreeMap<String, u64>>,
    cache_hits_exact: AtomicU64,
    cache_hits_ast: AtomicU64,
    cache_misses: AtomicU64,
    tokens_saved_total: AtomicU64,
    compute_vcpu_ms_total: AtomicU64,
    pub patch_to_feedback_ms: FixedHistogram,
    pub distillation_compression_ratio: FixedHistogram,
    pub agent_convergence_loops: FixedHistogram,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            runs_passed: AtomicU64::new(0),
            runs_failed: AtomicU64::new(0),
            runs_blocked: AtomicU64::new(0),
            runs_other: Mutex::new(BTreeMap::new()),
            cache_hits_exact: AtomicU64::new(0),
            cache_hits_ast: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            tokens_saved_total: AtomicU64::new(0),
            compute_vcpu_ms_total: AtomicU64::new(0),
            patch_to_feedback_ms: FixedHistogram::new(PATCH_TO_FEEDBACK_BOUNDS),
            distillation_compression_ratio: FixedHistogram::new(COMPRESSION_RATIO_BOUNDS),
            agent_convergence_loops: FixedHistogram::new(CONVERGENCE_LOOPS_BOUNDS),
        }
    }

    pub fn record_run(&self, record: &RunMetricsRecord<'_>) {
        match record.state {
            "PASSED" => {
                self.runs_passed.fetch_add(1, Ordering::Relaxed);
            }
            "FAILED" => {
                self.runs_failed.fetch_add(1, Ordering::Relaxed);
            }
            "BLOCKED_BY_POLICY" => {
                self.runs_blocked.fetch_add(1, Ordering::Relaxed);
            }
            other => {
                let mut guard = self
                    .runs_other
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *guard.entry(other.to_string()).or_insert(0) += 1;
            }
        }
        self.cache_hits_exact
            .fetch_add(record.exact_hits, Ordering::Relaxed);
        self.cache_hits_ast
            .fetch_add(record.ast_hits, Ordering::Relaxed);
        self.cache_misses
            .fetch_add(record.misses, Ordering::Relaxed);
        self.tokens_saved_total
            .fetch_add(record.tokens_saved, Ordering::Relaxed);
        self.compute_vcpu_ms_total
            .fetch_add(record.compute_vcpu_ms, Ordering::Relaxed);
        self.patch_to_feedback_ms
            .observe(record.patch_to_feedback_ms as f64);
    }

    pub fn record_compression_ratio(&self, ratio: f64) {
        self.distillation_compression_ratio.observe(ratio);
    }

    pub fn record_convergence_loops(&self, loops: u64) {
        self.agent_convergence_loops.observe(loops as f64);
    }

    pub fn render_prometheus(&self, finops: &FinOpsSummary) -> String {
        let mut out = String::with_capacity(4096);

        let passed = self
            .runs_passed
            .load(Ordering::Relaxed)
            .max(finops.passed_runs);
        let failed = self
            .runs_failed
            .load(Ordering::Relaxed)
            .max(finops.failed_runs);
        let blocked = self
            .runs_blocked
            .load(Ordering::Relaxed)
            .max(finops.blocked_runs);
        let other_runs = self
            .runs_other
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();

        writeln!(
            out,
            "# HELP sumex_runs_total Total speculative CI runs partitioned by terminal state."
        )
        .ok();
        writeln!(out, "# TYPE sumex_runs_total counter").ok();
        writeln!(out, "sumex_runs_total{{state=\"PASSED\"}} {passed}").ok();
        writeln!(out, "sumex_runs_total{{state=\"FAILED\"}} {failed}").ok();
        writeln!(
            out,
            "sumex_runs_total{{state=\"BLOCKED_BY_POLICY\"}} {blocked}"
        )
        .ok();
        for (state, count) in other_runs {
            let escaped = escape_prometheus_label_value(&state);
            writeln!(out, "sumex_runs_total{{state=\"{escaped}\"}} {count}").ok();
        }

        let exact = self
            .cache_hits_exact
            .load(Ordering::Relaxed)
            .max(finops.cache_hits_exact);
        let ast = self
            .cache_hits_ast
            .load(Ordering::Relaxed)
            .max(finops.cache_hits_ast);
        let misses = self
            .cache_misses
            .load(Ordering::Relaxed)
            .max(finops.cache_misses);

        writeln!(
            out,
            "# HELP sumex_step_cache_total Total pipeline step executions partitioned by CAS cache hit kind."
        )
        .ok();
        writeln!(out, "# TYPE sumex_step_cache_total counter").ok();
        writeln!(
            out,
            "sumex_step_cache_total{{hit_kind=\"EXACT_CAS\"}} {exact}"
        )
        .ok();
        writeln!(
            out,
            "sumex_step_cache_total{{hit_kind=\"AST_EARLY_CUTOFF\"}} {ast}"
        )
        .ok();
        writeln!(out, "sumex_step_cache_total{{hit_kind=\"NONE\"}} {misses}").ok();

        render_histogram(
            &mut out,
            "sumex_patch_to_feedback_ms",
            "Latency from SubmitPatch to distilled feedback in milliseconds.",
            &self.patch_to_feedback_ms,
        );
        render_histogram(
            &mut out,
            "sumex_distillation_compression_ratio",
            "Fraction of raw log bytes removed by sumex-distill.",
            &self.distillation_compression_ratio,
        );
        render_histogram(
            &mut out,
            "sumex_agent_convergence_loops",
            "Number of patch attempts per agent session until PASSED.",
            &self.agent_convergence_loops,
        );

        let tokens_saved = self
            .tokens_saved_total
            .load(Ordering::Relaxed)
            .max(finops.total_tokens_saved);
        let compute_vcpu_ms = self
            .compute_vcpu_ms_total
            .load(Ordering::Relaxed)
            .max(finops.total_compute_vcpu_ms);

        writeln!(
            out,
            "# HELP sumex_tokens_saved_total Cumulative estimated LLM tokens saved via log distillation."
        )
        .ok();
        writeln!(out, "# TYPE sumex_tokens_saved_total counter").ok();
        writeln!(out, "sumex_tokens_saved_total {tokens_saved}").ok();

        writeln!(
            out,
            "# HELP sumex_compute_vcpu_ms_total Cumulative non-cached step compute in vCPU-milliseconds."
        )
        .ok();
        writeln!(out, "# TYPE sumex_compute_vcpu_ms_total counter").ok();
        writeln!(out, "sumex_compute_vcpu_ms_total {compute_vcpu_ms}").ok();

        // Persistent SQLite-backed FinOps gauges (survive server restarts)
        render_scalar_gauge(
            &mut out,
            "sumex_finops_runs_total",
            "Total persisted terminal runs in SQLite.",
            finops.total_runs,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_finops_sessions_total",
            "Total persisted agent sessions in SQLite.",
            finops.total_sessions,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_finops_sessions_converged",
            "Persisted agent sessions with at least one PASSED run.",
            finops.converged_sessions,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_finops_sessions_abandoned",
            "Persisted agent sessions without any PASSED run.",
            finops.abandoned_sessions,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_finops_abandonment_rate",
            "Ratio of abandoned sessions to total sessions.",
            finops.abandonment_rate,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_finops_avg_convergence_loops",
            "Average attempts to reach PASSED across converged sessions.",
            finops.avg_convergence_loops,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_finops_avg_patch_to_feedback_ms",
            "Average patch-to-feedback latency in milliseconds across persisted runs.",
            finops.avg_patch_to_feedback_ms,
        );

        if !finops.by_repo.is_empty() {
            writeln!(
                out,
                "# HELP sumex_finops_repo_runs Persisted terminal runs partitioned by repository."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_repo_runs gauge").ok();
            for repo in &finops.by_repo {
                let r = escape_prometheus_label_value(&repo.repo_id);
                writeln!(
                    out,
                    "sumex_finops_repo_runs{{repo_id=\"{r}\"}} {}",
                    repo.runs
                )
                .ok();
            }

            writeln!(
                out,
                "# HELP sumex_finops_repo_tokens_saved Persisted tokens saved partitioned by repository."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_repo_tokens_saved gauge").ok();
            for repo in &finops.by_repo {
                let r = escape_prometheus_label_value(&repo.repo_id);
                writeln!(
                    out,
                    "sumex_finops_repo_tokens_saved{{repo_id=\"{r}\"}} {}",
                    repo.tokens_saved
                )
                .ok();
            }

            writeln!(
                out,
                "# HELP sumex_finops_repo_compute_vcpu_ms Persisted vCPU-ms partitioned by repository."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_repo_compute_vcpu_ms gauge").ok();
            for repo in &finops.by_repo {
                let r = escape_prometheus_label_value(&repo.repo_id);
                writeln!(
                    out,
                    "sumex_finops_repo_compute_vcpu_ms{{repo_id=\"{r}\"}} {}",
                    repo.compute_vcpu_ms
                )
                .ok();
            }

            writeln!(
                out,
                "# HELP sumex_finops_repo_abandonment_rate Persisted session abandonment rate partitioned by repository."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_repo_abandonment_rate gauge").ok();
            for repo in &finops.by_repo {
                let r = escape_prometheus_label_value(&repo.repo_id);
                writeln!(
                    out,
                    "sumex_finops_repo_abandonment_rate{{repo_id=\"{r}\"}} {}",
                    repo.abandonment_rate
                )
                .ok();
            }
        }

        if !finops.by_agent.is_empty() {
            writeln!(
                out,
                "# HELP sumex_finops_agent_runs Persisted terminal runs partitioned by actor_id and model."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_agent_runs gauge").ok();
            for agent in &finops.by_agent {
                let actor = escape_prometheus_label_value(&agent.actor_id);
                let model =
                    escape_prometheus_label_value(agent.model_name.as_deref().unwrap_or(""));
                writeln!(
                    out,
                    "sumex_finops_agent_runs{{actor_id=\"{actor}\",model=\"{model}\"}} {}",
                    agent.runs
                )
                .ok();
            }

            writeln!(
                out,
                "# HELP sumex_finops_agent_tokens_saved Persisted tokens saved partitioned by actor_id and model."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_agent_tokens_saved gauge").ok();
            for agent in &finops.by_agent {
                let actor = escape_prometheus_label_value(&agent.actor_id);
                let model =
                    escape_prometheus_label_value(agent.model_name.as_deref().unwrap_or(""));
                writeln!(
                    out,
                    "sumex_finops_agent_tokens_saved{{actor_id=\"{actor}\",model=\"{model}\"}} {}",
                    agent.tokens_saved
                )
                .ok();
            }

            writeln!(
                out,
                "# HELP sumex_finops_agent_compute_vcpu_seconds Persisted compute vCPU-seconds partitioned by actor_id and model."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_agent_compute_vcpu_seconds gauge").ok();
            for agent in &finops.by_agent {
                let actor = escape_prometheus_label_value(&agent.actor_id);
                let model =
                    escape_prometheus_label_value(agent.model_name.as_deref().unwrap_or(""));
                writeln!(
                    out,
                    "sumex_finops_agent_compute_vcpu_seconds{{actor_id=\"{actor}\",model=\"{model}\"}} {}",
                    agent.compute_vcpu_seconds
                )
                .ok();
            }
        }

        out
    }
}

pub fn escape_prometheus_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

fn render_scalar_gauge(out: &mut String, name: &str, help: &str, value: impl std::fmt::Display) {
    writeln!(out, "# HELP {name} {help}").ok();
    writeln!(out, "# TYPE {name} gauge").ok();
    writeln!(out, "{name} {value}").ok();
}

fn render_histogram(out: &mut String, name: &str, help: &str, hist: &FixedHistogram) {
    let (buckets, total, sum) = hist.snapshot();
    writeln!(out, "# HELP {name} {help}").ok();
    writeln!(out, "# TYPE {name} histogram").ok();
    for (bound, count) in buckets {
        writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {count}").ok();
    }
    writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {total}").ok();
    writeln!(out, "{name}_sum {sum}").ok();
    writeln!(out, "{name}_count {total}").ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use sumex_core::{AgentFinOpsSummary, CasStore, FileDelta, FileDeltaOp, RepoFinOpsSummary};
    use sumex_policy::{AuditActor, AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;

    static OTEL_GLOBAL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn prometheus_label_escaping_and_histogram_buckets_are_monotonic() {
        assert_eq!(
            escape_prometheus_label_value("org/repo\"quoted\\slash\nnewline"),
            r#"org/repo\"quoted\\slash\nnewline"#
        );

        let reg = MetricsRegistry::new();
        reg.record_run(&RunMetricsRecord {
            state: "PASSED",
            patch_to_feedback_ms: 25,
            tokens_saved: 150,
            compute_vcpu_ms: 40,
            exact_hits: 1,
            ast_hits: 0,
            misses: 1,
        });
        reg.record_run(&RunMetricsRecord {
            state: "FAILED",
            patch_to_feedback_ms: 1500,
            tokens_saved: 300,
            compute_vcpu_ms: 100,
            exact_hits: 0,
            ast_hits: 1,
            misses: 2,
        });
        reg.record_run(&RunMetricsRecord {
            state: "BLOCKED_BY_POLICY",
            patch_to_feedback_ms: 120_000,
            tokens_saved: 0,
            compute_vcpu_ms: 0,
            exact_hits: 0,
            ast_hits: 0,
            misses: 0,
        });
        reg.record_run(&RunMetricsRecord {
            state: "CANCELLED",
            patch_to_feedback_ms: 5,
            tokens_saved: 0,
            compute_vcpu_ms: 0,
            exact_hits: 0,
            ast_hits: 0,
            misses: 0,
        });
        reg.record_compression_ratio(0.85);
        reg.record_compression_ratio(0.95);
        reg.record_convergence_loops(2);
        reg.record_convergence_loops(1);
        // Invalid values (NaN / negative) are safely ignored
        reg.distillation_compression_ratio.observe(f64::NAN);
        reg.patch_to_feedback_ms.observe(-1.0);

        let finops = FinOpsSummary {
            total_runs: 5,
            passed_runs: 3, // larger than in-memory 1 -> simulates restart persistence
            failed_runs: 1,
            blocked_runs: 1,
            total_sessions: 2,
            converged_sessions: 1,
            abandoned_sessions: 1,
            abandonment_rate: 0.5,
            avg_convergence_loops: 2.0,
            total_tokens_saved: 999,
            total_compute_vcpu_ms: 420,
            avg_patch_to_feedback_ms: 40.0,
            cache_hits_exact: 4,
            cache_hits_ast: 2,
            cache_misses: 3,
            by_repo: vec![RepoFinOpsSummary {
                repo_id: "org/\"special\"\\repo\n1".into(),
                runs: 5,
                passed_runs: 3,
                failed_runs: 1,
                blocked_runs: 1,
                tokens_saved: 999,
                compute_vcpu_ms: 420,
                cache_hits_exact: 4,
                cache_hits_ast: 2,
                cache_misses: 3,
                abandonment_rate: 0.5,
            }],
            by_agent: vec![AgentFinOpsSummary {
                actor_id: "bot\\1".into(),
                model_name: Some("claude-\"sonnet\"".into()),
                runs: 5,
                passed_runs: 3,
                failed_runs: 1,
                blocked_runs: 1,
                tokens_saved: 999,
                compute_vcpu_ms: 420,
                compute_vcpu_seconds: 0.42,
            }],
        };

        let text = reg.render_prometheus(&finops);
        assert!(text.contains("sumex_runs_total{state=\"PASSED\"} 3"));
        assert!(text.contains("sumex_runs_total{state=\"FAILED\"} 1"));
        assert!(text.contains("sumex_runs_total{state=\"BLOCKED_BY_POLICY\"} 1"));
        assert!(text.contains("sumex_runs_total{state=\"CANCELLED\"} 1"));
        assert!(text.contains("sumex_step_cache_total{hit_kind=\"EXACT_CAS\"} 4"));
        assert!(text.contains("sumex_step_cache_total{hit_kind=\"AST_EARLY_CUTOFF\"} 2"));
        assert!(text.contains("sumex_step_cache_total{hit_kind=\"NONE\"} 3"));
        assert!(text.contains("sumex_tokens_saved_total 999"));
        assert!(text.contains("sumex_compute_vcpu_ms_total 420"));
        assert!(text.contains(r#"repo_id="org/\"special\"\\repo\n1""#));
        assert!(text.contains(r#"actor_id="bot\\1",model="claude-\"sonnet\"""#));

        // Verify bucket monotonicity & le="+Inf" == _count for all 3 histograms
        for hist_name in [
            "sumex_patch_to_feedback_ms",
            "sumex_distillation_compression_ratio",
            "sumex_agent_convergence_loops",
        ] {
            let prefix = format!("{hist_name}_bucket{{le=\"");
            let mut prev = 0u64;
            let mut inf_val = None;
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix(&prefix) {
                    let (le, val_str) = rest.split_once("\"} ").unwrap();
                    let val: u64 = val_str.parse().unwrap();
                    assert!(
                        val >= prev,
                        "histogram {hist_name} bucket {le} decreased: {val} < {prev}"
                    );
                    prev = val;
                    if le == "+Inf" {
                        inf_val = Some(val);
                    }
                }
            }
            let count_line = text
                .lines()
                .find(|l| l.starts_with(&format!("{hist_name}_count ")))
                .unwrap();
            let count_val: u64 = count_line
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(inf_val, Some(count_val));
        }
    }

    #[test]
    fn normalize_otlp_endpoint_appends_v1_metrics_once() {
        assert_eq!(
            normalize_otlp_metrics_endpoint("http://127.0.0.1:4318"),
            "http://127.0.0.1:4318/v1/metrics"
        );
        assert_eq!(
            normalize_otlp_metrics_endpoint("http://127.0.0.1:4318/"),
            "http://127.0.0.1:4318/v1/metrics"
        );
        assert_eq!(
            normalize_otlp_metrics_endpoint("http://collector:4318/v1/metrics/"),
            "http://collector:4318/v1/metrics"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn init_otel_metrics_exports_to_http_collector_and_rejects_bad_endpoint() {
        let _lock = OTEL_GLOBAL_LOCK.lock().await;
        assert!(init_otel_metrics(Some("http://[invalid host")).is_err());

        // Start a local HTTP server handling multiple OTLP POST /v1/metrics requests (force_flush + shutdown)
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_c = captured.clone();
        let server_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = listener.accept().await {
                let cap = captured_c.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = stream.read(&mut buf).await
                        && n > 0
                    {
                        cap.lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf[..n]).to_string());
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let guard = init_otel_metrics(Some(&format!("http://{addr}"))).unwrap();
        let meter = opentelemetry::global::meter("test-otlp-http");
        let counter = meter.u64_counter("sumex.test.counter").build();
        counter.add(1, &[]);
        guard.force_flush().unwrap();
        guard.shutdown().unwrap();
        // Idempotent second shutdown succeeds cleanly
        guard.shutdown().unwrap();
        server_task.abort();

        let reqs = captured.lock().unwrap();
        assert!(
            reqs.iter().any(|r| r.starts_with("POST /v1/metrics HTTP/")),
            "expected OTLP POST /v1/metrics request, got: {reqs:?}"
        );
    }

    #[tokio::test]
    async fn sdk_meter_provider_captures_sumex_engine_histograms_via_in_memory_exporter() {
        use opentelemetry_sdk::metrics::{
            InMemoryMetricExporter,
            data::{AggregatedMetrics, MetricData},
        };

        let _lock = OTEL_GLOBAL_LOCK.lock().await;
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_periodic_exporter(exporter.clone())
            .build();
        opentelemetry::global::set_meter_provider(provider.clone());

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = crate::engine::SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let noisy_fail_cmd = "for i in $(seq 1 40); do echo Compiling_noisy_dep_$i >&2; done; echo 'error[E0308]: mismatched types' >&2; exit 1";
        let fail_pipeline = format!(
            r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "otel-capture",
  steps: [step("build", {{ command: ["sh", "-c", "{noisy_fail_cmd}"] }})]
}});"#
        );
        let pass_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "otel-capture",
  steps: [step("build", { command: ["sh", "-c", "sleep 0.01 && echo ok"] })]
});"#;
        let actor = AuditActor {
            kind: "AGENT".into(),
            identity: "otel-agent".into(),
            model_name: Some("claude-sonnet".into()),
            model_version: None,
            session_id: Some("otel-sess-1".into()),
            origin_ref: None,
        };

        let fail_res = engine
            .execute_patch(crate::engine::PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: FileDeltaOp::Upsert,
                    content: fail_pipeline.as_bytes().to_vec(),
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
        assert_eq!(fail_res.state, "FAILED");

        let pass_res = engine
            .execute_patch(crate::engine::PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: FileDeltaOp::Upsert,
                    content: pass_pipeline.as_bytes().to_vec(),
                    mode: None,
                }],
                actor,
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(pass_res.state, "PASSED");

        provider.force_flush().unwrap();
        let resource_metrics = exporter.get_finished_metrics().unwrap();

        let mut stats: BTreeMap<String, (u64, f64)> = BTreeMap::new();
        for rm in &resource_metrics {
            for sm in rm.scope_metrics() {
                for m in sm.metrics() {
                    if let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() {
                        for dp in h.data_points() {
                            let entry = stats.entry(m.name().to_string()).or_insert((0, 0.0));
                            entry.0 += dp.count();
                            entry.1 += dp.sum();
                        }
                    }
                }
            }
        }
        let _ = provider.shutdown();

        let (p2f_count, p2f_sum) = stats
            .get("sumex.patch_to_feedback_ms")
            .copied()
            .expect("missing sumex.patch_to_feedback_ms data points");
        assert!(
            p2f_count >= 2,
            "expected >=2 latency points, got {p2f_count}"
        );
        assert!(
            p2f_sum > 0.0,
            "expected positive latency sum, got {p2f_sum}"
        );

        let (comp_count, comp_sum) = stats
            .get("sumex.distillation_compression_ratio")
            .copied()
            .expect("missing sumex.distillation_compression_ratio data points");
        assert!(comp_count >= 1);
        assert!(
            comp_sum > 0.0,
            "expected positive compression ratio sum, got {comp_sum}"
        );

        let (conv_count, conv_sum) = stats
            .get("sumex.agent_convergence_loops")
            .copied()
            .expect("missing sumex.agent_convergence_loops data points");
        assert!(conv_count >= 1);
        assert!(
            conv_sum >= 2.0,
            "expected convergence loops >= 2.0, got {conv_sum}"
        );
    }

    #[test]
    fn issue_200_validate_otlp_endpoint_rejects_unsafe_urls() {
        assert_eq!(
            validate_otlp_endpoint("http://127.0.0.1:4318").unwrap(),
            "http://127.0.0.1:4318/v1/metrics"
        );
        assert_eq!(
            validate_otlp_endpoint("https://otel.example.com/v1/metrics").unwrap(),
            "https://otel.example.com/v1/metrics"
        );
        for empty in ["", "   "] {
            assert!(
                validate_otlp_endpoint(empty).is_err(),
                "expected empty OTLP endpoint rejected: {empty:?}"
            );
        }
        for bad in [
            "file:///etc/passwd",
            "ftp://collector:4318",
            "javascript:alert(1)",
            "https://user:pass@otel.example.com",
            "https://otel.example.com?a=1",
            "https://otel.example.com#frag",
            "http://",
        ] {
            assert!(
                validate_otlp_endpoint(bad).is_err(),
                "expected invalid OTLP endpoint rejected: {bad}"
            );
            assert!(
                init_otel_metrics(Some(bad)).is_err(),
                "expected init_otel_metrics to reject: {bad}"
            );
        }
    }
}
