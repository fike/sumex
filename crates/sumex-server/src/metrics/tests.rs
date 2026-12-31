// SPDX-License-Identifier: Apache-2.0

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
        steps_executed: 2,
    });
    reg.record_run(&RunMetricsRecord {
        state: "FAILED",
        patch_to_feedback_ms: 1500,
        tokens_saved: 300,
        compute_vcpu_ms: 100,
        exact_hits: 0,
        ast_hits: 1,
        misses: 2,
        steps_executed: 3,
    });
    reg.record_run(&RunMetricsRecord {
        state: "BLOCKED_BY_POLICY",
        patch_to_feedback_ms: 120_000,
        tokens_saved: 0,
        compute_vcpu_ms: 0,
        exact_hits: 0,
        ast_hits: 0,
        misses: 0,
        steps_executed: 0,
    });
    reg.record_run(&RunMetricsRecord {
        state: "CANCELLED",
        patch_to_feedback_ms: 5,
        tokens_saved: 0,
        compute_vcpu_ms: 0,
        exact_hits: 0,
        ast_hits: 0,
        misses: 0,
        steps_executed: 1,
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
        total_steps: 9,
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
        ..Default::default()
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

#[tokio::test]
async fn issue_226_exports_cluster_pressure_pool_b_runner_error_and_otel_metrics() {
    let _guard = OTEL_GLOBAL_LOCK.lock().await;
    let exporter = opentelemetry_sdk::metrics::InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_periodic_exporter(exporter.clone())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let reg = MetricsRegistry::new();
    reg.record_queue_wait_ms(250);
    reg.record_pool_b_claim_ready_ms(1200);
    reg.record_pool_b_claim_error("unreconciled");
    reg.record_pool_b_claim_error("timeout");
    reg.record_runner_error("pool_b", "pool_b_unavailable");
    reg.record_runner_error("pool_a", "worker_timeout_or_transport");
    reg.record_run(&RunMetricsRecord {
        state: "PASSED",
        patch_to_feedback_ms: 10,
        tokens_saved: 0,
        compute_vcpu_ms: 0,
        exact_hits: 1,
        ast_hits: 0,
        misses: 0,
        steps_executed: 1,
    });

    let runtime = RuntimeMetricsSnapshot {
        cluster: Some(crate::cluster::ClusterStatusSnapshot {
            queued_steps: 2,
            total_workers: 1,
            total_slots: 4,
            effective_slots: 1,
            in_flight_slots: 1,
            total_vcpus: 4,
            used_vcpus: 2,
            total_memory_mb: 8192,
            used_memory_mb: 4096,
            workers: vec![crate::cluster::WorkerStatusDto {
                worker_id: "w-\"1\"".into(),
                endpoint: "http://127.0.0.1:50052".into(),
                pool: "warm".into(),
                backend: "local".into(),
                max_slots: 4,
                effective_slots: 1,
                in_flight: 1,
                capacity_vcpus: 4,
                used_vcpus: 2,
                capacity_memory_mb: 8192,
                used_memory_mb: 4096,
                l1_cached_blobs: 10,
                pressure: Some(crate::cluster::WorkerPressureSnapshot {
                    psi_cpu_some_avg10: 42.5,
                    psi_io_some_avg10: 12.25,
                    psi_memory_some_avg10: 1.0,
                    load_avg_1m: 3.5,
                    mem_available_bytes: 2_000_000_000,
                    mem_total_bytes: 8_000_000_000,
                    disk_available_bytes: 10_000_000_000,
                    disk_total_bytes: 100_000_000_000,
                    disk_used_ratio: 0.9,
                    cargo_target_bytes: 12_345_678,
                    host_vcpus: 4,
                }),
                age_ms: 50,
            }],
        }),
        step_queue: Some(crate::engine::StepQueueSnapshot {
            total_queued: 3,
            total_in_flight: 1,
            groups: BTreeMap::new(),
        }),
        pool_b: Some(crate::cluster::PoolBHealthSnapshot {
            claims_in_flight: 2,
            circuit_breaker_open: true,
            consecutive_failures: 3,
        }),
    };

    let text = reg.render_prometheus_with_runtime(&FinOpsSummary::default(), &runtime);
    for expected in [
        "sumex_cluster_workers_total 1",
        "sumex_cluster_slots_total 4",
        "sumex_cluster_in_flight_slots 1",
        "sumex_cluster_queued_steps 5",
        "sumex_queue_wait_ms_bucket{le=\"+Inf\"} 1",
        "sumex_queue_wait_ms_sum 250",
        r#"sumex_worker_effective_slots{worker_id="w-\"1\""} 1"#,
        r#"sumex_worker_psi_cpu_some10{worker_id="w-\"1\""} 42.5"#,
        r#"sumex_worker_psi_io_some10{worker_id="w-\"1\""} 12.25"#,
        r#"sumex_worker_mem_available_bytes{worker_id="w-\"1\""} 2000000000"#,
        r#"sumex_worker_disk_used_ratio{worker_id="w-\"1\""} 0.9"#,
        r#"sumex_worker_cargo_target_bytes{worker_id="w-\"1\""} 12345678"#,
        "sumex_pool_b_claims_in_flight 2",
        "sumex_pool_b_claim_ready_ms_bucket{le=\"+Inf\"} 1",
        "sumex_pool_b_claim_ready_ms_sum 1200",
        "sumex_pool_b_claim_errors_total{reason=\"unreconciled\"} 1",
        "sumex_pool_b_claim_errors_total{reason=\"timeout\"} 1",
        "sumex_pool_b_circuit_breaker_open 1",
        "sumex_runner_errors_total{pool=\"pool_b\",reason=\"pool_b_unavailable\"} 1",
        "sumex_runner_errors_total{pool=\"pool_a\",reason=\"worker_timeout_or_transport\"} 1",
    ] {
        assert!(
            text.contains(expected),
            "missing '{expected}' in runtime Prometheus output:\n{text}"
        );
    }

    provider.force_flush().unwrap();
    let finished = exporter.get_finished_metrics().unwrap();
    let mut names = std::collections::HashSet::new();
    for rm in &finished {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                names.insert(m.name().to_string());
            }
        }
    }
    let _ = provider.shutdown();
    for expected in [
        "sumex.steps_executed_total",
        "sumex.queue_wait_ms",
        "sumex.pool_b.claim_ready_ms",
        "sumex.pool_b.claim_errors_total",
        "sumex.runner_errors_total",
    ] {
        assert!(
            names.contains(expected),
            "missing OTel metric '{expected}' in {names:?}"
        );
    }
}

#[test]
fn issue_233_exports_pr_trigger_step_metrics_and_seeds_counters_monotonically() {
    use sumex_core::{GitHubPrRepoSummary, GitHubPrRunStateSummary, TriggerRunStateSummary};

    let reg = MetricsRegistry::new();
    let initial = FinOpsSummary {
        passed_runs: 5,
        failed_runs: 2,
        blocked_runs: 1,
        cache_hits_exact: 4,
        cache_hits_ast: 2,
        cache_misses: 3,
        total_tokens_saved: 500,
        total_compute_vcpu_ms: 1200,
        total_steps: 14,
        github_prs_by_repo: vec![GitHubPrRepoSummary {
            repo: "fike/\"sumex\"".into(),
            distinct_prs: 7,
        }],
        github_pr_runs: vec![
            GitHubPrRunStateSummary {
                repo: "fike/\"sumex\"".into(),
                state: "PASSED".into(),
                runs: 4,
            },
            GitHubPrRunStateSummary {
                repo: "fike/\"sumex\"".into(),
                state: "CANCELLED".into(),
                runs: 2,
            },
        ],
        by_trigger: vec![
            TriggerRunStateSummary {
                trigger: "github_pr".into(),
                state: "CANCELLED".into(),
                runs: 2,
            },
            TriggerRunStateSummary {
                trigger: "github_branch".into(),
                state: "CANCELLED".into(),
                runs: 1,
            },
            TriggerRunStateSummary {
                trigger: "github_tag".into(),
                state: "RUNNER_ERROR".into(),
                runs: 1,
            },
            TriggerRunStateSummary {
                trigger: "local".into(),
                state: "PASSED".into(),
                runs: 3,
            },
        ],
        ..Default::default()
    };

    reg.seed_from_finops(&initial);
    // Simulate GC pruning older rows -> counters must stay >= seeded values.
    reg.record_run(&RunMetricsRecord {
        state: "PASSED",
        patch_to_feedback_ms: 20,
        tokens_saved: 10,
        compute_vcpu_ms: 50,
        exact_hits: 1,
        ast_hits: 0,
        misses: 1,
        steps_executed: 1, // reconciled to max(1, 1+0+1) = 2
    });
    let after_gc = FinOpsSummary {
        passed_runs: 1,
        total_steps: 2,
        ..Default::default()
    };
    let text = reg.render_prometheus(&after_gc);
    for expected in [
        "sumex_runs_total{state=\"PASSED\"} 6",
        "sumex_runs_total{state=\"FAILED\"} 2",
        "sumex_runs_total{state=\"BLOCKED_BY_POLICY\"} 1",
        "sumex_runs_total{state=\"CANCELLED\"} 3",
        "sumex_runs_total{state=\"RUNNER_ERROR\"} 1",
        "sumex_step_cache_total{hit_kind=\"EXACT_CAS\"} 5",
        "sumex_step_cache_total{hit_kind=\"AST_EARLY_CUTOFF\"} 2",
        "sumex_step_cache_total{hit_kind=\"NONE\"} 4",
        "sumex_tokens_saved_total 510",
        "sumex_compute_vcpu_ms_total 1250",
        "sumex_steps_executed_total 16",
        "sumex_finops_steps_total 2",
    ] {
        assert!(
            text.contains(expected),
            "missing '{expected}' in seeded Prometheus output:\n{text}"
        );
    }

    let full_text = reg.render_prometheus(&initial);
    for expected in [
        r#"sumex_finops_github_prs_distinct{repo="fike/\"sumex\""} 7"#,
        r#"sumex_finops_github_pr_runs{repo="fike/\"sumex\"",state="PASSED"} 4"#,
        r#"sumex_finops_github_pr_runs{repo="fike/\"sumex\"",state="CANCELLED"} 2"#,
        r#"sumex_finops_runs_by_trigger{trigger="github_pr",state="CANCELLED"} 2"#,
        r#"sumex_finops_runs_by_trigger{trigger="github_branch",state="CANCELLED"} 1"#,
        r#"sumex_finops_runs_by_trigger{trigger="github_tag",state="RUNNER_ERROR"} 1"#,
        r#"sumex_finops_runs_by_trigger{trigger="local",state="PASSED"} 3"#,
        "sumex_finops_steps_total 14",
    ] {
        assert!(
            full_text.contains(expected),
            "missing '{expected}' in full Prometheus output:\n{full_text}"
        );
    }
    assert!(
        !full_text.contains("pr_number="),
        "metrics must never expose unbounded pr_number labels"
    );
}

#[test]
fn issue_246_exports_pool_b_compile_cache_seed_metrics() {
    let reg = MetricsRegistry::new();
    reg.record_pool_b_compile_cache_seed("hit_overlay", 12);
    reg.record_pool_b_compile_cache_seed("hit_overlay", 8);
    reg.record_pool_b_compile_cache_seed("already_seeded", 0);
    let text = reg.render_prometheus(&FinOpsSummary::default());
    assert!(text.contains(r#"sumex_pool_b_compile_cache_seed_total{outcome="hit_overlay"} 2"#));
    assert!(text.contains(r#"sumex_pool_b_compile_cache_seed_total{outcome="already_seeded"} 1"#));
    assert!(text.contains("sumex_pool_b_compile_cache_seed_ms_count 3"));
    assert!(text.contains("sumex_pool_b_compile_cache_seed_ms_sum 20"));
}

#[test]
fn issue_273_exports_compiler_cache_and_seed_hydration_metrics() {
    let reg = MetricsRegistry::new();
    let zero_text = reg.render_prometheus(&FinOpsSummary::default());
    assert!(zero_text.contains("sumex_compiler_cache_hits_total 0"));
    assert!(zero_text.contains("sumex_compiler_cache_misses_total 0"));
    assert!(zero_text.contains("sumex_compiler_cache_hit_ratio 0"));
    assert!(zero_text.contains("sumex_cargo_target_seed_hydration_ms_count 0"));

    reg.record_compiler_cache(3, 1);
    reg.record_seed_hydration("published", 45);
    reg.record_seed_hydration("skipped", 0);
    let text = reg.render_prometheus(&FinOpsSummary::default());
    assert!(text.contains("sumex_compiler_cache_hits_total 3"));
    assert!(text.contains("sumex_compiler_cache_misses_total 1"));
    assert!(text.contains("sumex_compiler_cache_hit_ratio 0.75"));
    assert!(text.contains(r#"sumex_cargo_target_seed_hydration_total{outcome="published"} 1"#));
    assert!(text.contains(r#"sumex_cargo_target_seed_hydration_total{outcome="skipped"} 1"#));
    assert!(text.contains("sumex_cargo_target_seed_hydration_ms_count 2"));
    assert!(text.contains("sumex_cargo_target_seed_hydration_ms_sum 45"));
}

#[test]
fn issue_309_exports_remote_compiler_cache_metrics_and_finops() {
    let reg = MetricsRegistry::new();
    let zero_text = reg.render_prometheus(&FinOpsSummary::default());
    assert!(zero_text.contains("sumex_remote_compiler_cache_hit_ratio 0"));
    assert!(zero_text.contains("sumex_remote_compiler_cache_entries 0"));
    assert!(zero_text.contains("sumex_remote_compiler_cache_stored_bytes 0"));

    reg.record_compiler_cache(3, 1);
    reg.record_remote_compiler_cache_put("pool_a", 512);
    reg.record_remote_compiler_cache_hit("pool_a", 256);
    reg.record_remote_compiler_cache_miss("pool_a");
    reg.record_remote_compiler_cache_hit("pool_b", 128);
    reg.record_remote_compiler_cache_hit("pool_b", 128);
    reg.record_remote_compiler_cache_put("pool_b", 64);
    reg.record_remote_compiler_cache_miss("pool_b");
    reg.record_remote_compiler_cache_miss("pool_b");

    let mut finops = FinOpsSummary::default();
    finops.compiler_cache.entries = 4;
    finops.compiler_cache.stored_bytes = 576;
    reg.enrich_compiler_cache_finops(&mut finops.compiler_cache);
    assert_eq!(finops.compiler_cache.step_hits, 3);
    assert_eq!(finops.compiler_cache.step_misses, 1);
    assert_eq!(finops.compiler_cache.step_hit_ratio, 0.75);
    assert_eq!(finops.compiler_cache.remote_hits, 3);
    assert_eq!(finops.compiler_cache.remote_misses, 3);
    assert_eq!(finops.compiler_cache.remote_hit_ratio, 0.5);
    assert_eq!(finops.compiler_cache.remote_puts, 2);
    assert_eq!(finops.compiler_cache.remote_bytes_served, 512);
    assert_eq!(finops.compiler_cache.remote_bytes_stored, 576);
    assert_eq!(finops.compiler_cache.pool_a_hits, 1);
    assert_eq!(finops.compiler_cache.pool_a_misses, 1);
    assert_eq!(finops.compiler_cache.pool_b_hits, 2);
    assert_eq!(finops.compiler_cache.pool_b_misses, 2);

    let text = reg.render_prometheus(&finops);
    for expected in [
        r#"sumex_remote_compiler_cache_hits_total{pool="pool_a"} 1"#,
        r#"sumex_remote_compiler_cache_hits_total{pool="pool_b"} 2"#,
        r#"sumex_remote_compiler_cache_misses_total{pool="pool_a"} 1"#,
        r#"sumex_remote_compiler_cache_misses_total{pool="pool_b"} 2"#,
        r#"sumex_remote_compiler_cache_puts_total{pool="pool_a"} 1"#,
        r#"sumex_remote_compiler_cache_puts_total{pool="pool_b"} 1"#,
        r#"sumex_remote_compiler_cache_bytes_served_total{pool="pool_a"} 256"#,
        r#"sumex_remote_compiler_cache_bytes_served_total{pool="pool_b"} 256"#,
        r#"sumex_remote_compiler_cache_bytes_stored_total{pool="pool_a"} 512"#,
        r#"sumex_remote_compiler_cache_bytes_stored_total{pool="pool_b"} 64"#,
        "sumex_remote_compiler_cache_hit_ratio 0.5",
        "sumex_remote_compiler_cache_entries 4",
        "sumex_remote_compiler_cache_stored_bytes 576",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }

    reg.set_l2_cas_quotas(Some(1024), Some(2048));
    reg.record_l2_cas_gc(&sumex_core::GcStats {
        removed_cache_entries: 0,
        removed_runs: 0,
        removed_blobs: 2,
        freed_bytes: 512,
        quota_evicted_entries: 3,
        quota_evicted_bytes: 512,
        compiler_cache_distinct_bytes: 768,
        cas_objects_bytes: 1536,
    });
    reg.record_l2_cas_watermark_trigger();
    let quota_text = reg.render_prometheus(&finops);
    for expected in [
        "sumex_remote_compiler_cache_distinct_bytes 768",
        "sumex_l2_cas_objects_bytes 1536",
        "sumex_l2_cas_quota_bytes 2048",
        "sumex_remote_compiler_cache_quota_bytes 1024",
        "sumex_l2_cas_quota_evictions_total 3",
        "sumex_l2_cas_quota_evicted_bytes_total 512",
        "sumex_l2_cas_watermark_gc_triggers_total 1",
    ] {
        assert!(
            quota_text.contains(expected),
            "missing {expected:?} in:\n{quota_text}"
        );
    }
}

#[test]
fn issue_307_fixed_histogram_ignores_non_finite_and_negative_values() {
    let hist = FixedHistogram::new(&[1.0, 10.0]);
    hist.observe(f64::NAN);
    hist.observe(f64::INFINITY);
    hist.observe(f64::NEG_INFINITY);
    hist.observe(-0.01);
    let (buckets, count, sum) = hist.snapshot();
    assert_eq!(count, 0);
    assert_eq!(sum, 0.0);
    assert_eq!(buckets, vec![(1.0, 0), (10.0, 0)]);

    hist.observe(0.0);
    let (buckets, count, sum) = hist.snapshot();
    assert_eq!(count, 1);
    assert_eq!(sum, 0.0);
    assert_eq!(buckets, vec![(1.0, 1), (10.0, 1)]);
}
