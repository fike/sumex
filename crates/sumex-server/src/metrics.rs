// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram};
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
const QUEUE_WAIT_MS_BOUNDS: &[f64] = &[
    10.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0, 60000.0, 300000.0,
    1800000.0,
];
const POOL_B_CLAIM_READY_MS_BOUNDS: &[f64] = &[
    50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0, 60000.0, 120000.0,
];
const POOL_B_COMPILE_CACHE_SEED_MS_BOUNDS: &[f64] = &[
    5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 15000.0, 30000.0,
];
const COMPRESSION_RATIO_BOUNDS: &[f64] = &[0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 1.0];
const CONVERGENCE_LOOPS_BOUNDS: &[f64] = &[1.0, 2.0, 3.0, 5.0, 8.0, 13.0];

/// Live cluster, queue, and Pool B health snapshots exported alongside persistent FinOps metrics.
#[derive(Debug, Clone, Default)]
pub struct RuntimeMetricsSnapshot {
    pub cluster: Option<crate::cluster::ClusterStatusSnapshot>,
    pub step_queue: Option<crate::engine::StepQueueSnapshot>,
    pub pool_b: Option<crate::cluster::PoolBHealthSnapshot>,
}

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
    pub steps_executed: u64,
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

mod histogram;
pub use histogram::FixedHistogram;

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
    steps_executed_total: AtomicU64,
    pub patch_to_feedback_ms: FixedHistogram,
    pub distillation_compression_ratio: FixedHistogram,
    pub agent_convergence_loops: FixedHistogram,
    pub queue_wait_ms: FixedHistogram,
    pub pool_b_claim_ready_ms: FixedHistogram,
    pub pool_b_compile_cache_seed_ms: FixedHistogram,
    pub cargo_target_seed_hydration_ms: FixedHistogram,
    pool_b_lease_reuses_total: AtomicU64,
    compiler_cache_hits_total: AtomicU64,
    compiler_cache_misses_total: AtomicU64,
    remote_cc_pool_a_hits: AtomicU64,
    remote_cc_pool_a_misses: AtomicU64,
    remote_cc_pool_a_puts: AtomicU64,
    remote_cc_pool_a_bytes_served: AtomicU64,
    remote_cc_pool_a_bytes_stored: AtomicU64,
    remote_cc_pool_b_hits: AtomicU64,
    remote_cc_pool_b_misses: AtomicU64,
    remote_cc_pool_b_puts: AtomicU64,
    remote_cc_pool_b_bytes_served: AtomicU64,
    remote_cc_pool_b_bytes_stored: AtomicU64,
    l2_cas_objects_bytes: AtomicU64,
    remote_cc_distinct_bytes: AtomicU64,
    l2_cas_quota_bytes: AtomicU64,
    remote_cc_quota_bytes: AtomicU64,
    l2_cas_quota_evictions_total: AtomicU64,
    l2_cas_quota_evicted_bytes_total: AtomicU64,
    l2_cas_watermark_gc_triggers_total: AtomicU64,
    pool_b_compile_cache_seed: Mutex<BTreeMap<String, u64>>,
    cargo_target_seed_hydration: Mutex<BTreeMap<String, u64>>,
    pool_b_claim_errors: Mutex<BTreeMap<String, u64>>,
    runner_errors: Mutex<BTreeMap<(String, String), u64>>,
    otel_steps_executed_total: Counter<u64>,
    otel_queue_wait_ms: Histogram<f64>,
    otel_pool_b_claim_ready_ms: Histogram<f64>,
    otel_pool_b_compile_cache_seed_ms: Histogram<f64>,
    otel_cargo_target_seed_hydration_ms: Histogram<f64>,
    otel_pool_b_lease_reuses_total: Counter<u64>,
    otel_compiler_cache_hits_total: Counter<u64>,
    otel_compiler_cache_misses_total: Counter<u64>,
    otel_remote_cc_hits_total: Counter<u64>,
    otel_remote_cc_misses_total: Counter<u64>,
    otel_remote_cc_puts_total: Counter<u64>,
    otel_remote_cc_bytes_served_total: Counter<u64>,
    otel_remote_cc_bytes_stored_total: Counter<u64>,
    otel_l2_cas_quota_evictions_total: Counter<u64>,
    otel_l2_cas_quota_evicted_bytes_total: Counter<u64>,
    otel_l2_cas_watermark_gc_triggers_total: Counter<u64>,
    otel_pool_b_compile_cache_seed: Counter<u64>,
    otel_cargo_target_seed_hydration: Counter<u64>,
    otel_pool_b_claim_errors: Counter<u64>,
    otel_runner_errors: Counter<u64>,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        let meter = opentelemetry::global::meter("sumex-server");
        let otel_steps_executed_total = meter
            .u64_counter("sumex.steps_executed_total")
            .with_description("Total pipeline steps executed (reconciled with cache counters)")
            .build();
        let otel_queue_wait_ms = meter
            .f64_histogram("sumex.queue_wait_ms")
            .with_description("Time spent waiting in concurrency_group step queues (ms)")
            .build();
        let otel_pool_b_claim_ready_ms = meter
            .f64_histogram("sumex.pool_b.claim_ready_ms")
            .with_description("Latency until Pool B SandboxClaim becomes Ready with podIP (ms)")
            .build();
        let otel_pool_b_compile_cache_seed_ms = meter
            .f64_histogram("sumex.pool_b.compile_cache_seed_ms")
            .with_description("Duration of Pool B read-only Cargo target seed staging (ms)")
            .build();
        let otel_cargo_target_seed_hydration_ms = meter
            .f64_histogram("sumex.cargo_target_seed.hydration_ms")
            .with_description("Duration of automatic post-merge Cargo target seed hydration (ms)")
            .build();
        let otel_pool_b_lease_reuses_total = meter
            .u64_counter("sumex.pool_b.lease_reuses_total")
            .with_description("Total steps reusing an active run-scoped Pool B SandboxClaim lease")
            .build();
        let otel_compiler_cache_hits_total = meter
            .u64_counter("sumex.compiler_cache.hits_total")
            .with_description("Total sccache compiler cache hits across step executions")
            .build();
        let otel_compiler_cache_misses_total = meter
            .u64_counter("sumex.compiler_cache.misses_total")
            .with_description("Total sccache compiler cache misses across step executions")
            .build();
        let otel_remote_cc_hits_total = meter
            .u64_counter("sumex.remote_compiler_cache.hits_total")
            .with_description("Total remote L2 CAS compiler cache GET hits partitioned by pool")
            .build();
        let otel_remote_cc_misses_total = meter
            .u64_counter("sumex.remote_compiler_cache.misses_total")
            .with_description("Total remote L2 CAS compiler cache GET misses partitioned by pool")
            .build();
        let otel_remote_cc_puts_total = meter
            .u64_counter("sumex.remote_compiler_cache.puts_total")
            .with_description("Total remote L2 CAS compiler cache PUT writes partitioned by pool")
            .build();
        let otel_remote_cc_bytes_served_total = meter
            .u64_counter("sumex.remote_compiler_cache.bytes_served_total")
            .with_description(
                "Total bytes served by remote L2 CAS compiler cache partitioned by pool",
            )
            .build();
        let otel_remote_cc_bytes_stored_total = meter
            .u64_counter("sumex.remote_compiler_cache.bytes_stored_total")
            .with_description(
                "Total bytes stored into remote L2 CAS compiler cache partitioned by pool",
            )
            .build();
        let otel_l2_cas_quota_evictions_total = meter
            .u64_counter("sumex.l2_cas.quota_evictions")
            .with_description("Total L2 CAS and compiler_cache entries evicted by LRU byte quotas")
            .build();
        let otel_l2_cas_quota_evicted_bytes_total = meter
            .u64_counter("sumex.l2_cas.quota_evicted_bytes")
            .with_description("Total deduplicated bytes targeted for L2 CAS LRU quota eviction")
            .build();
        let otel_l2_cas_watermark_gc_triggers_total = meter
            .u64_counter("sumex.l2_cas.watermark_gc_triggers")
            .with_description("Total debounced L2 CAS high-watermark GC wakeups triggered")
            .build();
        let otel_pool_b_compile_cache_seed = meter
            .u64_counter("sumex.pool_b.compile_cache_seed_total")
            .with_description(
                "Total Pool B read-only Cargo target seed attempts partitioned by outcome",
            )
            .build();
        let otel_cargo_target_seed_hydration = meter
            .u64_counter("sumex.cargo_target_seed.hydration_total")
            .with_description(
                "Total automatic post-merge Cargo target seed hydration attempts partitioned by outcome",
            )
            .build();
        let otel_pool_b_claim_errors = meter
            .u64_counter("sumex.pool_b.claim_errors_total")
            .with_description("Total Pool B SandboxClaim failures partitioned by reason")
            .build();
        let otel_runner_errors = meter
            .u64_counter("sumex.runner_errors_total")
            .with_description("Total RUNNER_ERROR failures partitioned by pool and reason")
            .build();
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
            steps_executed_total: AtomicU64::new(0),
            patch_to_feedback_ms: FixedHistogram::new(PATCH_TO_FEEDBACK_BOUNDS),
            distillation_compression_ratio: FixedHistogram::new(COMPRESSION_RATIO_BOUNDS),
            agent_convergence_loops: FixedHistogram::new(CONVERGENCE_LOOPS_BOUNDS),
            queue_wait_ms: FixedHistogram::new(QUEUE_WAIT_MS_BOUNDS),
            pool_b_claim_ready_ms: FixedHistogram::new(POOL_B_CLAIM_READY_MS_BOUNDS),
            pool_b_compile_cache_seed_ms: FixedHistogram::new(POOL_B_COMPILE_CACHE_SEED_MS_BOUNDS),
            cargo_target_seed_hydration_ms: FixedHistogram::new(
                POOL_B_COMPILE_CACHE_SEED_MS_BOUNDS,
            ),
            pool_b_lease_reuses_total: AtomicU64::new(0),
            compiler_cache_hits_total: AtomicU64::new(0),
            compiler_cache_misses_total: AtomicU64::new(0),
            remote_cc_pool_a_hits: AtomicU64::new(0),
            remote_cc_pool_a_misses: AtomicU64::new(0),
            remote_cc_pool_a_puts: AtomicU64::new(0),
            remote_cc_pool_a_bytes_served: AtomicU64::new(0),
            remote_cc_pool_a_bytes_stored: AtomicU64::new(0),
            remote_cc_pool_b_hits: AtomicU64::new(0),
            remote_cc_pool_b_misses: AtomicU64::new(0),
            remote_cc_pool_b_puts: AtomicU64::new(0),
            remote_cc_pool_b_bytes_served: AtomicU64::new(0),
            remote_cc_pool_b_bytes_stored: AtomicU64::new(0),
            l2_cas_objects_bytes: AtomicU64::new(0),
            remote_cc_distinct_bytes: AtomicU64::new(0),
            l2_cas_quota_bytes: AtomicU64::new(0),
            remote_cc_quota_bytes: AtomicU64::new(0),
            l2_cas_quota_evictions_total: AtomicU64::new(0),
            l2_cas_quota_evicted_bytes_total: AtomicU64::new(0),
            l2_cas_watermark_gc_triggers_total: AtomicU64::new(0),
            pool_b_compile_cache_seed: Mutex::new(BTreeMap::new()),
            cargo_target_seed_hydration: Mutex::new(BTreeMap::new()),
            pool_b_claim_errors: Mutex::new(BTreeMap::new()),
            runner_errors: Mutex::new(BTreeMap::new()),
            otel_steps_executed_total,
            otel_queue_wait_ms,
            otel_pool_b_claim_ready_ms,
            otel_pool_b_compile_cache_seed_ms,
            otel_cargo_target_seed_hydration_ms,
            otel_pool_b_lease_reuses_total,
            otel_compiler_cache_hits_total,
            otel_compiler_cache_misses_total,
            otel_remote_cc_hits_total,
            otel_remote_cc_misses_total,
            otel_remote_cc_puts_total,
            otel_remote_cc_bytes_served_total,
            otel_remote_cc_bytes_stored_total,
            otel_l2_cas_quota_evictions_total,
            otel_l2_cas_quota_evicted_bytes_total,
            otel_l2_cas_watermark_gc_triggers_total,
            otel_pool_b_compile_cache_seed,
            otel_cargo_target_seed_hydration,
            otel_pool_b_claim_errors,
            otel_runner_errors,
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
        let steps = record.steps_executed.max(
            record
                .exact_hits
                .saturating_add(record.ast_hits)
                .saturating_add(record.misses),
        );
        self.steps_executed_total
            .fetch_add(steps, Ordering::Relaxed);
        self.otel_steps_executed_total.add(steps, &[]);
        self.patch_to_feedback_ms
            .observe(record.patch_to_feedback_ms as f64);
    }

    /// Monotonically seeds in-memory counters from persisted SQLite `FinOpsSummary` aggregates on startup.
    pub fn seed_from_finops(&self, finops: &FinOpsSummary) {
        self.runs_passed
            .fetch_max(finops.passed_runs, Ordering::Relaxed);
        self.runs_failed
            .fetch_max(finops.failed_runs, Ordering::Relaxed);
        self.runs_blocked
            .fetch_max(finops.blocked_runs, Ordering::Relaxed);
        self.cache_hits_exact
            .fetch_max(finops.cache_hits_exact, Ordering::Relaxed);
        self.cache_hits_ast
            .fetch_max(finops.cache_hits_ast, Ordering::Relaxed);
        self.cache_misses
            .fetch_max(finops.cache_misses, Ordering::Relaxed);
        self.tokens_saved_total
            .fetch_max(finops.total_tokens_saved, Ordering::Relaxed);
        self.compute_vcpu_ms_total
            .fetch_max(finops.total_compute_vcpu_ms, Ordering::Relaxed);
        self.steps_executed_total
            .fetch_max(finops.total_steps, Ordering::Relaxed);

        let persisted_other = aggregate_other_run_states(finops);
        if !persisted_other.is_empty() {
            let mut guard = self
                .runs_other
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for (state, count) in persisted_other {
                let entry = guard.entry(state).or_insert(0);
                *entry = (*entry).max(count);
            }
        }
    }

    pub fn record_compression_ratio(&self, ratio: f64) {
        self.distillation_compression_ratio.observe(ratio);
    }

    pub fn record_convergence_loops(&self, loops: u64) {
        self.agent_convergence_loops.observe(loops as f64);
    }

    pub fn record_queue_wait_ms(&self, waited_ms: u64) {
        let v = waited_ms as f64;
        self.queue_wait_ms.observe(v);
        self.otel_queue_wait_ms.record(v, &[]);
    }

    pub fn record_pool_b_claim_ready_ms(&self, ready_ms: u64) {
        let v = ready_ms as f64;
        self.pool_b_claim_ready_ms.observe(v);
        self.otel_pool_b_claim_ready_ms.record(v, &[]);
    }

    pub fn record_pool_b_lease_reuse(&self) {
        self.pool_b_lease_reuses_total
            .fetch_add(1, Ordering::Relaxed);
        self.otel_pool_b_lease_reuses_total.add(1, &[]);
    }

    pub fn record_pool_b_compile_cache_seed(&self, outcome: &str, duration_ms: u64) {
        let mut guard = self
            .pool_b_compile_cache_seed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard.entry(outcome.to_string()).or_insert(0) += 1;
        drop(guard);
        let v = duration_ms as f64;
        self.pool_b_compile_cache_seed_ms.observe(v);
        self.otel_pool_b_compile_cache_seed
            .add(1, &[KeyValue::new("outcome", outcome.to_string())]);
        self.otel_pool_b_compile_cache_seed_ms
            .record(v, &[KeyValue::new("outcome", outcome.to_string())]);
    }

    pub fn record_compiler_cache(&self, hits: u64, misses: u64) {
        self.compiler_cache_hits_total
            .fetch_add(hits, Ordering::Relaxed);
        self.otel_compiler_cache_hits_total.add(hits, &[]);
        self.compiler_cache_misses_total
            .fetch_add(misses, Ordering::Relaxed);
        self.otel_compiler_cache_misses_total.add(misses, &[]);
    }

    pub fn record_remote_compiler_cache_hit(&self, pool: &str, bytes_served: u64) {
        let (hits, bytes) = if pool == "pool_b" {
            (
                &self.remote_cc_pool_b_hits,
                &self.remote_cc_pool_b_bytes_served,
            )
        } else {
            (
                &self.remote_cc_pool_a_hits,
                &self.remote_cc_pool_a_bytes_served,
            )
        };
        hits.fetch_add(1, Ordering::Relaxed);
        bytes.fetch_add(bytes_served, Ordering::Relaxed);
        let attrs = [KeyValue::new("pool", pool.to_string())];
        self.otel_remote_cc_hits_total.add(1, &attrs);
        self.otel_remote_cc_bytes_served_total
            .add(bytes_served, &attrs);
    }

    pub fn record_remote_compiler_cache_miss(&self, pool: &str) {
        let misses = if pool == "pool_b" {
            &self.remote_cc_pool_b_misses
        } else {
            &self.remote_cc_pool_a_misses
        };
        misses.fetch_add(1, Ordering::Relaxed);
        self.otel_remote_cc_misses_total
            .add(1, &[KeyValue::new("pool", pool.to_string())]);
    }

    pub fn record_remote_compiler_cache_put(&self, pool: &str, bytes_stored: u64) {
        let (puts, bytes) = if pool == "pool_b" {
            (
                &self.remote_cc_pool_b_puts,
                &self.remote_cc_pool_b_bytes_stored,
            )
        } else {
            (
                &self.remote_cc_pool_a_puts,
                &self.remote_cc_pool_a_bytes_stored,
            )
        };
        puts.fetch_add(1, Ordering::Relaxed);
        bytes.fetch_add(bytes_stored, Ordering::Relaxed);
        let attrs = [KeyValue::new("pool", pool.to_string())];
        self.otel_remote_cc_puts_total.add(1, &attrs);
        self.otel_remote_cc_bytes_stored_total
            .add(bytes_stored, &attrs);
    }

    pub fn set_l2_cas_quotas(
        &self,
        compiler_cache_max_bytes: Option<u64>,
        gc_max_bytes: Option<u64>,
    ) {
        self.remote_cc_quota_bytes
            .store(compiler_cache_max_bytes.unwrap_or(0), Ordering::Relaxed);
        self.l2_cas_quota_bytes
            .store(gc_max_bytes.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn set_l2_cas_usage(&self, cas_objects_bytes: u64, compiler_cache_distinct_bytes: u64) {
        self.l2_cas_objects_bytes
            .store(cas_objects_bytes, Ordering::Relaxed);
        self.remote_cc_distinct_bytes
            .store(compiler_cache_distinct_bytes, Ordering::Relaxed);
    }

    pub fn record_l2_cas_gc(&self, stats: &sumex_core::GcStats) {
        self.set_l2_cas_usage(stats.cas_objects_bytes, stats.compiler_cache_distinct_bytes);
        if stats.quota_evicted_entries > 0 {
            self.l2_cas_quota_evictions_total
                .fetch_add(stats.quota_evicted_entries, Ordering::Relaxed);
            self.otel_l2_cas_quota_evictions_total
                .add(stats.quota_evicted_entries, &[]);
        }
        if stats.quota_evicted_bytes > 0 {
            self.l2_cas_quota_evicted_bytes_total
                .fetch_add(stats.quota_evicted_bytes, Ordering::Relaxed);
            self.otel_l2_cas_quota_evicted_bytes_total
                .add(stats.quota_evicted_bytes, &[]);
        }
    }

    pub fn record_l2_cas_watermark_trigger(&self) {
        self.l2_cas_watermark_gc_triggers_total
            .fetch_add(1, Ordering::Relaxed);
        self.otel_l2_cas_watermark_gc_triggers_total.add(1, &[]);
    }

    pub fn enrich_compiler_cache_finops(
        &self,
        summary: &mut sumex_core::CompilerCacheFinOpsSummary,
    ) {
        let step_hits = self.compiler_cache_hits_total.load(Ordering::Relaxed);
        let step_misses = self.compiler_cache_misses_total.load(Ordering::Relaxed);
        let step_total = step_hits.saturating_add(step_misses);

        let pool_a_hits = self.remote_cc_pool_a_hits.load(Ordering::Relaxed);
        let pool_a_misses = self.remote_cc_pool_a_misses.load(Ordering::Relaxed);
        let pool_b_hits = self.remote_cc_pool_b_hits.load(Ordering::Relaxed);
        let pool_b_misses = self.remote_cc_pool_b_misses.load(Ordering::Relaxed);
        let remote_hits = pool_a_hits.saturating_add(pool_b_hits);
        let remote_misses = pool_a_misses.saturating_add(pool_b_misses);
        let remote_total = remote_hits.saturating_add(remote_misses);

        summary.step_hits = step_hits;
        summary.step_misses = step_misses;
        summary.step_hit_ratio = if step_total == 0 {
            0.0
        } else {
            step_hits as f64 / step_total as f64
        };
        summary.remote_hits = remote_hits;
        summary.remote_misses = remote_misses;
        summary.remote_hit_ratio = if remote_total == 0 {
            0.0
        } else {
            remote_hits as f64 / remote_total as f64
        };
        summary.remote_puts = self
            .remote_cc_pool_a_puts
            .load(Ordering::Relaxed)
            .saturating_add(self.remote_cc_pool_b_puts.load(Ordering::Relaxed));
        summary.remote_bytes_served = self
            .remote_cc_pool_a_bytes_served
            .load(Ordering::Relaxed)
            .saturating_add(self.remote_cc_pool_b_bytes_served.load(Ordering::Relaxed));
        summary.remote_bytes_stored = self
            .remote_cc_pool_a_bytes_stored
            .load(Ordering::Relaxed)
            .saturating_add(self.remote_cc_pool_b_bytes_stored.load(Ordering::Relaxed));
        summary.pool_a_hits = pool_a_hits;
        summary.pool_a_misses = pool_a_misses;
        summary.pool_b_hits = pool_b_hits;
        summary.pool_b_misses = pool_b_misses;
    }

    pub fn record_seed_hydration(&self, outcome: &str, duration_ms: u64) {
        let mut guard = self
            .cargo_target_seed_hydration
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard.entry(outcome.to_string()).or_insert(0) += 1;
        drop(guard);
        let v = duration_ms as f64;
        self.cargo_target_seed_hydration_ms.observe(v);
        self.otel_cargo_target_seed_hydration
            .add(1, &[KeyValue::new("outcome", outcome.to_string())]);
        self.otel_cargo_target_seed_hydration_ms
            .record(v, &[KeyValue::new("outcome", outcome.to_string())]);
    }

    pub fn record_pool_b_claim_error(&self, reason: &str) {
        let mut guard = self
            .pool_b_claim_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard.entry(reason.to_string()).or_insert(0) += 1;
        drop(guard);
        self.otel_pool_b_claim_errors
            .add(1, &[KeyValue::new("reason", reason.to_string())]);
    }

    pub fn record_runner_error(&self, pool: &str, reason: &str) {
        let mut guard = self
            .runner_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard
            .entry((pool.to_string(), reason.to_string()))
            .or_insert(0) += 1;
        drop(guard);
        self.otel_runner_errors.add(
            1,
            &[
                KeyValue::new("pool", pool.to_string()),
                KeyValue::new("reason", reason.to_string()),
            ],
        );
    }

    pub fn render_prometheus(&self, finops: &FinOpsSummary) -> String {
        self.render_prometheus_with_runtime(finops, &RuntimeMetricsSnapshot::default())
    }

    pub fn render_prometheus_with_runtime(
        &self,
        finops: &FinOpsSummary,
        runtime: &RuntimeMetricsSnapshot,
    ) -> String {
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
        let mut other_runs = self
            .runs_other
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        for (state, count) in aggregate_other_run_states(finops) {
            let entry = other_runs.entry(state).or_insert(0);
            *entry = (*entry).max(count);
        }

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

        let steps_executed = self
            .steps_executed_total
            .load(Ordering::Relaxed)
            .max(finops.total_steps);
        writeln!(
            out,
            "# HELP sumex_steps_executed_total Total pipeline steps executed (reconciled with cache counters)."
        )
        .ok();
        writeln!(out, "# TYPE sumex_steps_executed_total counter").ok();
        writeln!(out, "sumex_steps_executed_total {steps_executed}").ok();

        // Persistent SQLite-backed FinOps gauges (survive server restarts)
        render_scalar_gauge(
            &mut out,
            "sumex_finops_runs_total",
            "Total persisted terminal runs in SQLite.",
            finops.total_runs,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_finops_steps_total",
            "Total persisted pipeline steps reconciled across steps_json and cache counters.",
            finops.total_steps,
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

        if !finops.github_prs_by_repo.is_empty() {
            writeln!(
                out,
                "# HELP sumex_finops_github_prs_distinct Distinct GitHub pull requests evaluated per repository."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_github_prs_distinct gauge").ok();
            for item in &finops.github_prs_by_repo {
                let repo = escape_prometheus_label_value(&item.repo);
                writeln!(
                    out,
                    "sumex_finops_github_prs_distinct{{repo=\"{repo}\"}} {}",
                    item.distinct_prs
                )
                .ok();
            }
        }

        if !finops.github_pr_runs.is_empty() {
            writeln!(
                out,
                "# HELP sumex_finops_github_pr_runs Persisted GitHub pull request runs partitioned by repository and terminal state."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_github_pr_runs gauge").ok();
            for item in &finops.github_pr_runs {
                let repo = escape_prometheus_label_value(&item.repo);
                let state = escape_prometheus_label_value(&item.state);
                writeln!(
                    out,
                    "sumex_finops_github_pr_runs{{repo=\"{repo}\",state=\"{state}\"}} {}",
                    item.runs
                )
                .ok();
            }
        }

        if !finops.by_trigger.is_empty() {
            writeln!(
                out,
                "# HELP sumex_finops_runs_by_trigger Persisted terminal runs partitioned by trigger kind and terminal state."
            )
            .ok();
            writeln!(out, "# TYPE sumex_finops_runs_by_trigger gauge").ok();
            for item in &finops.by_trigger {
                let trigger = escape_prometheus_label_value(&item.trigger);
                let state = escape_prometheus_label_value(&item.state);
                writeln!(
                    out,
                    "sumex_finops_runs_by_trigger{{trigger=\"{trigger}\",state=\"{state}\"}} {}",
                    item.runs
                )
                .ok();
            }
        }

        // Live Pool A, step concurrency queue, worker pressure, Pool B, and RUNNER_ERROR telemetry.
        let (workers_total, slots_total, in_flight_slots, cluster_queued) = match &runtime.cluster {
            Some(c) => (
                c.total_workers as u64,
                u64::from(c.total_slots),
                u64::from(c.in_flight_slots),
                c.queued_steps,
            ),
            None => (0, 0, 0, 0),
        };
        let step_queued = runtime
            .step_queue
            .as_ref()
            .map_or(0, |q| q.total_queued as u64);
        render_scalar_gauge(
            &mut out,
            "sumex_cluster_workers_total",
            "Number of active remote workers registered in the control plane.",
            workers_total,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_cluster_slots_total",
            "Total configured execution slots across active remote workers.",
            slots_total,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_cluster_in_flight_slots",
            "Currently occupied execution slots across active remote workers.",
            in_flight_slots,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_cluster_queued_steps",
            "Steps currently waiting in cluster pool and concurrency_group queues.",
            cluster_queued.saturating_add(step_queued),
        );
        render_histogram(
            &mut out,
            "sumex_queue_wait_ms",
            "Time spent waiting in concurrency_group step queues in milliseconds.",
            &self.queue_wait_ms,
        );

        if let Some(ref c) = runtime.cluster
            && !c.workers.is_empty()
        {
            writeln!(
                out,
                "# HELP sumex_worker_effective_slots Dynamic admission slot cap per worker after pressure throttling."
            )
            .ok();
            writeln!(out, "# TYPE sumex_worker_effective_slots gauge").ok();
            for w in &c.workers {
                let wid = escape_prometheus_label_value(&w.worker_id);
                writeln!(
                    out,
                    "sumex_worker_effective_slots{{worker_id=\"{wid}\"}} {}",
                    w.effective_slots
                )
                .ok();
            }

            let with_pressure: Vec<_> = c
                .workers
                .iter()
                .filter_map(|w| w.pressure.as_ref().map(|p| (&w.worker_id, p)))
                .collect();
            if !with_pressure.is_empty() {
                writeln!(
                    out,
                    "# HELP sumex_worker_psi_cpu_some10 Worker Linux PSI CPU some avg10 percentage."
                )
                .ok();
                writeln!(out, "# TYPE sumex_worker_psi_cpu_some10 gauge").ok();
                for (wid_raw, p) in &with_pressure {
                    let wid = escape_prometheus_label_value(wid_raw);
                    writeln!(
                        out,
                        "sumex_worker_psi_cpu_some10{{worker_id=\"{wid}\"}} {}",
                        p.psi_cpu_some_avg10
                    )
                    .ok();
                }

                writeln!(
                    out,
                    "# HELP sumex_worker_psi_io_some10 Worker Linux PSI IO some avg10 percentage."
                )
                .ok();
                writeln!(out, "# TYPE sumex_worker_psi_io_some10 gauge").ok();
                for (wid_raw, p) in &with_pressure {
                    let wid = escape_prometheus_label_value(wid_raw);
                    writeln!(
                        out,
                        "sumex_worker_psi_io_some10{{worker_id=\"{wid}\"}} {}",
                        p.psi_io_some_avg10
                    )
                    .ok();
                }

                writeln!(
                    out,
                    "# HELP sumex_worker_mem_available_bytes Worker available memory in bytes."
                )
                .ok();
                writeln!(out, "# TYPE sumex_worker_mem_available_bytes gauge").ok();
                for (wid_raw, p) in &with_pressure {
                    let wid = escape_prometheus_label_value(wid_raw);
                    writeln!(
                        out,
                        "sumex_worker_mem_available_bytes{{worker_id=\"{wid}\"}} {}",
                        p.mem_available_bytes
                    )
                    .ok();
                }

                writeln!(
                    out,
                    "# HELP sumex_worker_disk_used_ratio Worker filesystem used ratio (0.0..=1.0)."
                )
                .ok();
                writeln!(out, "# TYPE sumex_worker_disk_used_ratio gauge").ok();
                for (wid_raw, p) in &with_pressure {
                    let wid = escape_prometheus_label_value(wid_raw);
                    writeln!(
                        out,
                        "sumex_worker_disk_used_ratio{{worker_id=\"{wid}\"}} {}",
                        p.disk_used_ratio
                    )
                    .ok();
                }

                writeln!(
                    out,
                    "# HELP sumex_worker_cargo_target_bytes Size of worker shared CARGO_TARGET_DIR in bytes."
                )
                .ok();
                writeln!(out, "# TYPE sumex_worker_cargo_target_bytes gauge").ok();
                for (wid_raw, p) in &with_pressure {
                    let wid = escape_prometheus_label_value(wid_raw);
                    writeln!(
                        out,
                        "sumex_worker_cargo_target_bytes{{worker_id=\"{wid}\"}} {}",
                        p.cargo_target_bytes
                    )
                    .ok();
                }
            }
        }

        let (claims_in_flight, breaker_open) = match runtime.pool_b {
            Some(pb) => (pb.claims_in_flight, u64::from(pb.circuit_breaker_open)),
            None => (0, 0),
        };
        render_scalar_gauge(
            &mut out,
            "sumex_pool_b_claims_in_flight",
            "Active Pool B Kubernetes SandboxClaims currently in flight.",
            claims_in_flight,
        );
        render_histogram(
            &mut out,
            "sumex_pool_b_claim_ready_ms",
            "Latency until Pool B SandboxClaim becomes Ready with a pod IP in milliseconds.",
            &self.pool_b_claim_ready_ms,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_pool_b_circuit_breaker_open",
            "Whether the Pool B availability circuit breaker is currently open (1) or closed (0).",
            breaker_open,
        );
        let lease_reuses = self.pool_b_lease_reuses_total.load(Ordering::Relaxed);
        writeln!(
            out,
            "# HELP sumex_pool_b_lease_reuses_total Total steps reusing an active run-scoped Pool B SandboxClaim lease."
        )
        .ok();
        writeln!(out, "# TYPE sumex_pool_b_lease_reuses_total counter").ok();
        writeln!(out, "sumex_pool_b_lease_reuses_total {lease_reuses}").ok();

        let seed_outcomes = self
            .pool_b_compile_cache_seed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !seed_outcomes.is_empty() {
            writeln!(
                out,
                "# HELP sumex_pool_b_compile_cache_seed_total Total Pool B read-only Cargo target seed attempts partitioned by outcome."
            )
            .ok();
            writeln!(out, "# TYPE sumex_pool_b_compile_cache_seed_total counter").ok();
            for (outcome, count) in seed_outcomes {
                let o = escape_prometheus_label_value(&outcome);
                writeln!(
                    out,
                    "sumex_pool_b_compile_cache_seed_total{{outcome=\"{o}\"}} {count}"
                )
                .ok();
            }
        }
        render_histogram(
            &mut out,
            "sumex_pool_b_compile_cache_seed_ms",
            "Duration of Pool B read-only Cargo target seed staging attempts in milliseconds.",
            &self.pool_b_compile_cache_seed_ms,
        );

        let cc_hits = self.compiler_cache_hits_total.load(Ordering::Relaxed);
        let cc_misses = self.compiler_cache_misses_total.load(Ordering::Relaxed);
        let cc_total = cc_hits.saturating_add(cc_misses);
        let cc_ratio = if cc_total == 0 {
            0.0
        } else {
            cc_hits as f64 / cc_total as f64
        };
        writeln!(
            out,
            "# HELP sumex_compiler_cache_hits_total Total sccache compiler cache hits."
        )
        .ok();
        writeln!(out, "# TYPE sumex_compiler_cache_hits_total counter").ok();
        writeln!(out, "sumex_compiler_cache_hits_total {cc_hits}").ok();
        writeln!(
            out,
            "# HELP sumex_compiler_cache_misses_total Total sccache compiler cache misses."
        )
        .ok();
        writeln!(out, "# TYPE sumex_compiler_cache_misses_total counter").ok();
        writeln!(out, "sumex_compiler_cache_misses_total {cc_misses}").ok();
        writeln!(
            out,
            "# HELP sumex_compiler_cache_hit_ratio Ratio of sccache compiler cache hits to total lookups."
        )
        .ok();
        writeln!(out, "# TYPE sumex_compiler_cache_hit_ratio gauge").ok();
        writeln!(out, "sumex_compiler_cache_hit_ratio {cc_ratio}").ok();

        let r_a_hits = self.remote_cc_pool_a_hits.load(Ordering::Relaxed);
        let r_b_hits = self.remote_cc_pool_b_hits.load(Ordering::Relaxed);
        let r_a_misses = self.remote_cc_pool_a_misses.load(Ordering::Relaxed);
        let r_b_misses = self.remote_cc_pool_b_misses.load(Ordering::Relaxed);
        let r_a_puts = self.remote_cc_pool_a_puts.load(Ordering::Relaxed);
        let r_b_puts = self.remote_cc_pool_b_puts.load(Ordering::Relaxed);
        let r_a_served = self.remote_cc_pool_a_bytes_served.load(Ordering::Relaxed);
        let r_b_served = self.remote_cc_pool_b_bytes_served.load(Ordering::Relaxed);
        let r_a_stored = self.remote_cc_pool_a_bytes_stored.load(Ordering::Relaxed);
        let r_b_stored = self.remote_cc_pool_b_bytes_stored.load(Ordering::Relaxed);
        let r_total_hits = r_a_hits.saturating_add(r_b_hits);
        let r_total_lookups = r_total_hits
            .saturating_add(r_a_misses)
            .saturating_add(r_b_misses);
        let r_ratio = if r_total_lookups == 0 {
            0.0
        } else {
            r_total_hits as f64 / r_total_lookups as f64
        };
        writeln!(
            out,
            "# HELP sumex_remote_compiler_cache_hits_total Total remote L2 CAS compiler cache GET hits partitioned by pool."
        )
        .ok();
        writeln!(out, "# TYPE sumex_remote_compiler_cache_hits_total counter").ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_hits_total{{pool=\"pool_a\"}} {r_a_hits}"
        )
        .ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_hits_total{{pool=\"pool_b\"}} {r_b_hits}"
        )
        .ok();
        writeln!(
            out,
            "# HELP sumex_remote_compiler_cache_misses_total Total remote L2 CAS compiler cache GET misses partitioned by pool."
        )
        .ok();
        writeln!(
            out,
            "# TYPE sumex_remote_compiler_cache_misses_total counter"
        )
        .ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_misses_total{{pool=\"pool_a\"}} {r_a_misses}"
        )
        .ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_misses_total{{pool=\"pool_b\"}} {r_b_misses}"
        )
        .ok();
        writeln!(
            out,
            "# HELP sumex_remote_compiler_cache_puts_total Total remote L2 CAS compiler cache PUT writes partitioned by pool."
        )
        .ok();
        writeln!(out, "# TYPE sumex_remote_compiler_cache_puts_total counter").ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_puts_total{{pool=\"pool_a\"}} {r_a_puts}"
        )
        .ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_puts_total{{pool=\"pool_b\"}} {r_b_puts}"
        )
        .ok();
        writeln!(
            out,
            "# HELP sumex_remote_compiler_cache_bytes_served_total Total bytes served by remote L2 CAS compiler cache partitioned by pool."
        )
        .ok();
        writeln!(
            out,
            "# TYPE sumex_remote_compiler_cache_bytes_served_total counter"
        )
        .ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_bytes_served_total{{pool=\"pool_a\"}} {r_a_served}"
        )
        .ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_bytes_served_total{{pool=\"pool_b\"}} {r_b_served}"
        )
        .ok();
        writeln!(
            out,
            "# HELP sumex_remote_compiler_cache_bytes_stored_total Total bytes stored into remote L2 CAS compiler cache partitioned by pool."
        )
        .ok();
        writeln!(
            out,
            "# TYPE sumex_remote_compiler_cache_bytes_stored_total counter"
        )
        .ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_bytes_stored_total{{pool=\"pool_a\"}} {r_a_stored}"
        )
        .ok();
        writeln!(
            out,
            "sumex_remote_compiler_cache_bytes_stored_total{{pool=\"pool_b\"}} {r_b_stored}"
        )
        .ok();
        writeln!(
            out,
            "# HELP sumex_remote_compiler_cache_hit_ratio Ratio of remote L2 CAS compiler cache GET hits to total GET lookups."
        )
        .ok();
        writeln!(out, "# TYPE sumex_remote_compiler_cache_hit_ratio gauge").ok();
        writeln!(out, "sumex_remote_compiler_cache_hit_ratio {r_ratio}").ok();
        render_scalar_gauge(
            &mut out,
            "sumex_remote_compiler_cache_entries",
            "Total entries currently indexed in Control Plane L2 compiler_cache.",
            finops.compiler_cache.entries,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_remote_compiler_cache_stored_bytes",
            "Total logical bytes indexed in Control Plane L2 compiler_cache.",
            finops.compiler_cache.stored_bytes,
        );
        render_scalar_gauge(
            &mut out,
            "sumex_remote_compiler_cache_distinct_bytes",
            "Deduplicated bytes across distinct cas_hash blobs in Control Plane L2 compiler_cache.",
            self.remote_cc_distinct_bytes.load(Ordering::Relaxed),
        );
        render_scalar_gauge(
            &mut out,
            "sumex_l2_cas_objects_bytes",
            "Total published blob bytes stored in Control Plane L2 cas/objects.",
            self.l2_cas_objects_bytes.load(Ordering::Relaxed),
        );
        render_scalar_gauge(
            &mut out,
            "sumex_l2_cas_quota_bytes",
            "Configured total L2 CAS disk byte cap (0 disables).",
            self.l2_cas_quota_bytes.load(Ordering::Relaxed),
        );
        render_scalar_gauge(
            &mut out,
            "sumex_remote_compiler_cache_quota_bytes",
            "Configured deduplicated L2 compiler_cache byte cap (0 disables).",
            self.remote_cc_quota_bytes.load(Ordering::Relaxed),
        );
        writeln!(
            out,
            "# HELP sumex_l2_cas_quota_evictions_total Total L2 CAS and compiler_cache entries evicted by LRU byte quotas."
        )
        .ok();
        writeln!(out, "# TYPE sumex_l2_cas_quota_evictions_total counter").ok();
        writeln!(
            out,
            "sumex_l2_cas_quota_evictions_total {}",
            self.l2_cas_quota_evictions_total.load(Ordering::Relaxed)
        )
        .ok();
        writeln!(
            out,
            "# HELP sumex_l2_cas_quota_evicted_bytes_total Total deduplicated bytes targeted for L2 CAS LRU quota eviction."
        )
        .ok();
        writeln!(out, "# TYPE sumex_l2_cas_quota_evicted_bytes_total counter").ok();
        writeln!(
            out,
            "sumex_l2_cas_quota_evicted_bytes_total {}",
            self.l2_cas_quota_evicted_bytes_total
                .load(Ordering::Relaxed)
        )
        .ok();
        writeln!(
            out,
            "# HELP sumex_l2_cas_watermark_gc_triggers_total Total debounced L2 CAS high-watermark GC wakeups triggered."
        )
        .ok();
        writeln!(
            out,
            "# TYPE sumex_l2_cas_watermark_gc_triggers_total counter"
        )
        .ok();
        writeln!(
            out,
            "sumex_l2_cas_watermark_gc_triggers_total {}",
            self.l2_cas_watermark_gc_triggers_total
                .load(Ordering::Relaxed)
        )
        .ok();

        let hydration_outcomes = self
            .cargo_target_seed_hydration
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !hydration_outcomes.is_empty() {
            writeln!(
                out,
                "# HELP sumex_cargo_target_seed_hydration_total Total automatic post-merge Cargo target seed hydration attempts partitioned by outcome."
            )
            .ok();
            writeln!(
                out,
                "# TYPE sumex_cargo_target_seed_hydration_total counter"
            )
            .ok();
            for (outcome, count) in hydration_outcomes {
                let o = escape_prometheus_label_value(&outcome);
                writeln!(
                    out,
                    "sumex_cargo_target_seed_hydration_total{{outcome=\"{o}\"}} {count}"
                )
                .ok();
            }
        }
        render_histogram(
            &mut out,
            "sumex_cargo_target_seed_hydration_ms",
            "Duration of automatic post-merge Cargo target seed hydration attempts in milliseconds.",
            &self.cargo_target_seed_hydration_ms,
        );

        let pool_b_errs = self
            .pool_b_claim_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !pool_b_errs.is_empty() {
            writeln!(
                out,
                "# HELP sumex_pool_b_claim_errors_total Total Pool B SandboxClaim errors partitioned by reason."
            )
            .ok();
            writeln!(out, "# TYPE sumex_pool_b_claim_errors_total counter").ok();
            for (reason, count) in pool_b_errs {
                let r = escape_prometheus_label_value(&reason);
                writeln!(
                    out,
                    "sumex_pool_b_claim_errors_total{{reason=\"{r}\"}} {count}"
                )
                .ok();
            }
        }

        let runner_errs = self
            .runner_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !runner_errs.is_empty() {
            writeln!(
                out,
                "# HELP sumex_runner_errors_total Total RUNNER_ERROR reports partitioned by pool and reason."
            )
            .ok();
            writeln!(out, "# TYPE sumex_runner_errors_total counter").ok();
            for ((pool, reason), count) in runner_errs {
                let p = escape_prometheus_label_value(&pool);
                let r = escape_prometheus_label_value(&reason);
                writeln!(
                    out,
                    "sumex_runner_errors_total{{pool=\"{p}\",reason=\"{r}\"}} {count}"
                )
                .ok();
            }
        }

        out
    }
}

pub fn aggregate_other_run_states(finops: &FinOpsSummary) -> BTreeMap<String, u64> {
    let mut totals = BTreeMap::new();
    for item in &finops.by_trigger {
        if !matches!(
            item.state.as_str(),
            "PASSED" | "FAILED" | "BLOCKED_BY_POLICY"
        ) {
            let entry = totals.entry(item.state.clone()).or_insert(0u64);
            *entry = entry.saturating_add(item.runs);
        }
    }
    totals
}

fn escape_prometheus_label_value(raw: &str) -> String {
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
mod tests;
