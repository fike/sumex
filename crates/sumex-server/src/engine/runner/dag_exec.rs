// SPDX-License-Identifier: Apache-2.0

use super::*;

impl SumexEngine {
    pub(in crate::engine) async fn run_dag_and_evals(
        &self,
        input: DagRunInput<'_>,
    ) -> std::result::Result<DagExecutionOutcome, WaveFailure> {
        let lease_guard = RunLeaseScopeGuard::new(self.k8s_pool_b.clone(), input.run_id);
        let res = self.run_dag_and_evals_inner(input).await;
        lease_guard.release().await;
        res
    }

    pub(in crate::engine) async fn run_dag_and_evals_inner(
        &self,
        input: DagRunInput<'_>,
    ) -> std::result::Result<DagExecutionOutcome, WaveFailure> {
        let DagRunInput {
            run_id,
            tx,
            sub,
            options,
            observer,
            ws,
            policy_eval,
            mut cancel_rx_run,
        } = input;
        // 2. Load and evaluate `.sumex/pipeline.ts` via oxc + rquickjs sandbox
        let mut pinned_pipeline_written = false;
        let ts_source = if let Some(ref trusted_ts) = options.trusted_pipeline_ts {
            overwrite_trusted_pipeline_ts(&ws.root, trusted_ts).map_err(|err| WaveFailure {
                err,
                step_results: vec![],
                diagnostics: vec![],
                dag: None,
            })?;
            pinned_pipeline_written = true;
            trusted_ts.clone()
        } else if options.force_high_risk_isolation {
            return Err(WaveFailure {
                err: anyhow::anyhow!(
                    "missing trusted .sumex/pipeline.ts on base commit for untrusted PR"
                ),
                step_results: vec![],
                diagnostics: vec![],
                dag: None,
            });
        } else {
            read_confined_pipeline_ts(&ws.root).map_err(|err| WaveFailure {
                err,
                step_results: vec![],
                diagnostics: vec![],
                dag: None,
            })?
        };
        let pipeline_sha256 = Some(sumex_core::cas::sha256_hex(ts_source.as_bytes()));

        let dag = self
            .evaluate_pipeline_ts_offloaded(ts_source)
            .await
            .map_err(|err| WaveFailure {
                err,
                step_results: vec![],
                diagnostics: vec![],
                dag: None,
            })?;
        for target in &sub.target_steps {
            let known =
                dag.step_by_id(target).is_some() || dag.evals.iter().any(|e| &e.id == target);
            if !known {
                return Err(WaveFailure {
                    err: anyhow::anyhow!("unknown target step or eval '{target}'"),
                    step_results: vec![],
                    diagnostics: vec![],
                    dag: Some(Box::new(dag)),
                });
            }
        }
        let (waves, effective_target_steps) =
            resolve_target_execution_plan(&dag, &sub.stages, &sub.target_steps).map_err(|e| {
                WaveFailure {
                    err: anyhow::Error::from(e),
                    step_results: vec![],
                    diagnostics: vec![],
                    dag: Some(Box::new(dag.clone())),
                }
            })?;

        let mut step_results = Vec::new();
        let mut all_diagnostics = Vec::new();
        let mut any_failed = false;
        let mut file_index = if pinned_pipeline_written {
            let mut idx = ws.initial_index.clone();
            let ws_root = ws.root.clone();
            tokio::task::spawn_blocking(move || {
                idx.refresh_paths(&ws_root, &[".sumex/pipeline.ts".to_string()])?;
                Ok::<_, std::io::Error>(idx)
            })
            .await
            .context("workspace index refresh task panicked")
            .map_err(|err| WaveFailure {
                err,
                step_results: vec![],
                diagnostics: vec![],
                dag: Some(Box::new(dag.clone())),
            })?
            .map_err(|e| WaveFailure {
                err: anyhow::Error::from(e),
                step_results: vec![],
                diagnostics: vec![],
                dag: Some(Box::new(dag.clone())),
            })?
        } else {
            ws.initial_index.clone()
        };
        let mut wave_dirty_paths: Vec<String> = Vec::new();
        let mut wave_requires_full_scan = false;
        let mut passed_steps = std::collections::HashSet::<String>::new();
        let force_high_risk_isolation = options.force_high_risk_isolation;
        let authoritative_trunk_push = options.authoritative_trunk_push;
        let dispatch_risk_level = policy_eval.risk_level.as_str().to_string();
        let allow_warm_trunk_routing = compute_allow_warm_trunk_routing(
            policy_eval,
            authoritative_trunk_push,
            sub.preapplied_diff,
            sub.extra_files.is_empty(),
            force_high_risk_isolation,
        );
        let authoritative_release = compute_authoritative_release(
            options.authoritative_release_tag.as_deref(),
            policy_eval,
            sub.preapplied_diff,
            sub.extra_files.is_empty(),
            force_high_risk_isolation,
            &sub.stages,
        );
        let action_platform = resolve_action_platform();
        let step_pr_key = options
            .pr_key
            .clone()
            .or_else(|| sub.actor.session_id.clone())
            .unwrap_or_else(|| run_id.to_string());
        let any_step_requests_diff = dag.steps.iter().any(|s| {
            s.env_allowlist
                .iter()
                .any(|k| k == sumex_runner::STEP_DIFF_ENV_VAR)
        });
        let (step_diff, step_diff_sha256) = if any_step_requests_diff {
            let composed = compose_step_unified_diff(
                &sub.unified_diff,
                &sub.extra_files,
                sumex_runner::MAX_STEP_DIFF_BYTES,
            )
            .map(Arc::new);
            let digest = composed
                .as_deref()
                .map(|d| sumex_core::cas::sha256_hex(d.as_bytes()));
            (composed, digest)
        } else {
            (None, None)
        };
        let step_duration_estimates = self
            .cas
            .recent_step_durations_ms(&sub.repo_id, 20)
            .await
            .unwrap_or_default();
        let run_id = run_id.to_string();
        let observer_owned = observer.cloned();

        let mut scheduler = DagReadyQueue::from_planned_waves(
            &waves,
            &effective_target_steps,
            &dag,
            &step_duration_estimates,
        );
        let mutant_cache_seed = if scheduler
            .any_selected_requests_env(&dag, sumex_runner::STEP_MUTANT_CACHE_SEED_ENV_VAR)
        {
            let rows = self
                .cas
                .list_mutant_outcomes_for_repo(&sub.repo_id, 10_000)
                .await
                .unwrap_or_default();
            let encoded =
                encode_mutant_cache_seed(&rows, sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES);
            Some(Arc::new(encoded))
        } else {
            None
        };
        let (failure_cancel_tx, failure_cancel_rx) = tokio::sync::watch::channel(false);
        let mut pending_mutant_updates: Vec<Vec<u8>> = Vec::new();
        let mut in_flight = tokio::task::JoinSet::new();
        let mut runner_err: Option<anyhow::Error> = None;
        let observer = &observer_owned;
        let options = cancel_rx_run.clone();

        'dag_loop: loop {
            if !any_failed {
                loop {
                    if cancel_rx_run.as_ref().is_some_and(|rx| *rx.borrow()) {
                        runner_err = Some(anyhow::Error::new(RunCancelledError {
                            reason: "run superseded before starting next ready step".to_string(),
                        }));
                        break 'dag_loop;
                    }
                    if should_defer_full_scan_until_in_flight_drains(
                        wave_requires_full_scan,
                        self.runner.isolates_workspace(),
                        !in_flight.is_empty(),
                    ) {
                        break;
                    }
                    let batch = scheduler.take_ready_batch();
                    if batch.is_empty() {
                        break;
                    }
                    match classify_wave_index_action(wave_requires_full_scan, &wave_dirty_paths) {
                        WaveIndexAction::FullScan => {
                            let ws_root = ws.root.clone();
                            let scan_res = tokio::task::spawn_blocking(move || {
                                sumex_core::WorkspaceFileIndex::scan(&ws_root)
                            })
                            .await
                            .context("workspace index scan task panicked");
                            match scan_res {
                                Ok(Ok(idx)) => {
                                    file_index = idx;
                                    wave_requires_full_scan = false;
                                    wave_dirty_paths.clear();
                                }
                                Ok(Err(e)) => {
                                    runner_err = Some(anyhow::Error::from(e));
                                    break 'dag_loop;
                                }
                                Err(err) => {
                                    runner_err = Some(err);
                                    break 'dag_loop;
                                }
                            }
                        }
                        WaveIndexAction::IncrementalRefresh => {
                            let mut dirty = std::mem::take(&mut wave_dirty_paths);
                            dirty.sort();
                            dirty.dedup();
                            let mut idx = file_index;
                            let ws_root = ws.root.clone();
                            let refresh_res = tokio::task::spawn_blocking(move || {
                                idx.refresh_paths(&ws_root, &dirty)?;
                                Ok::<_, std::io::Error>(idx)
                            })
                            .await
                            .context("workspace index refresh task panicked");
                            match refresh_res {
                                Ok(Ok(idx)) => {
                                    file_index = idx;
                                }
                                Ok(Err(e)) => {
                                    runner_err = Some(anyhow::Error::from(e));
                                    break 'dag_loop;
                                }
                                Err(err) => {
                                    runner_err = Some(err);
                                    break 'dag_loop;
                                }
                            }
                        }
                        WaveIndexAction::Reuse => {}
                    }
                    for step_id in batch {
                        let Some(step) = dag.step_by_id(&step_id).cloned() else {
                            runner_err = Some(anyhow::anyhow!(
                                "ready-queue scheduler yielded unknown step '{step_id}'"
                            ));
                            break 'dag_loop;
                        };
                        let upstream_inputs = dag.upstream_interface_inputs(&step.id);
                        let step_allows_diff = step
                            .env_allowlist
                            .iter()
                            .any(|k| k == sumex_runner::STEP_DIFF_ENV_VAR);
                        let step_allows_mutant_seed = step
                            .env_allowlist
                            .iter()
                            .any(|k| k == sumex_runner::STEP_MUTANT_CACHE_SEED_ENV_VAR);
                        let (mut resolved_env, static_env) =
                            sumex_runner::resolve_action_env(&step);
                        if step_allows_diff {
                            let diff_key_val =
                                step_diff_sha256.as_ref().map(|h| format!("sha256:{h}"));
                            for (k, v) in &mut resolved_env {
                                if k == sumex_runner::STEP_DIFF_ENV_VAR {
                                    *v = diff_key_val.clone();
                                }
                            }
                        }
                        let key_inputs = sumex_core::ActionKeyInputs {
                            repo_id: &sub.repo_id,
                            step_id: &step.id,
                            command: &step.command,
                            commands: &step.commands,
                            workdir: &step.workdir,
                            self_inputs: &step.inputs,
                            upstream_inputs: &upstream_inputs,
                            outputs: &step.outputs,
                            env_vars: &resolved_env,
                            static_env: &static_env,
                            distiller: step.distiller.as_str(),
                            isolation: step.isolation.as_str(),
                            runner_backend: self.runner.backend_name(),
                            platform: &action_platform,
                            services: &step.services,
                        };
                        let action_key = match file_index.compute_scoped_action_key(&key_inputs) {
                            Ok(k) => k,
                            Err(e) => {
                                runner_err = Some(anyhow::Error::from(e));
                                break 'dag_loop;
                            }
                        };
                        let all_deps_passed = !step.depends_on.is_empty()
                            && dag
                                .transitive_dependencies(&step.id)
                                .iter()
                                .all(|dep| passed_steps.contains(dep));
                        let ast_action_key = if should_compute_ast_action_key(
                            &step.cache_policy,
                            step.ast_early_cutoff.enabled,
                            all_deps_passed,
                        ) {
                            let mut idx = file_index;
                            let ws_root_ast = ws.root.clone();
                            let repo_id_ast = sub.repo_id.clone();
                            let step_ast = step.clone();
                            let upstream_ast = upstream_inputs.clone();
                            let resolved_env_ast = resolved_env.clone();
                            let static_env_ast = static_env.clone();
                            let backend_ast = self.runner.backend_name();
                            let platform_ast = action_platform.clone();
                            let ast_res = tokio::task::spawn_blocking(move || {
                                let inputs_ast = sumex_core::ActionKeyInputs {
                                    repo_id: &repo_id_ast,
                                    step_id: &step_ast.id,
                                    command: &step_ast.command,
                                    commands: &step_ast.commands,
                                    workdir: &step_ast.workdir,
                                    self_inputs: &step_ast.inputs,
                                    upstream_inputs: &upstream_ast,
                                    outputs: &step_ast.outputs,
                                    env_vars: &resolved_env_ast,
                                    static_env: &static_env_ast,
                                    distiller: step_ast.distiller.as_str(),
                                    isolation: step_ast.isolation.as_str(),
                                    runner_backend: backend_ast,
                                    platform: &platform_ast,
                                    services: &step_ast.services,
                                };
                                let key_res = idx.compute_ast_action_key(
                                    &ws_root_ast,
                                    &inputs_ast,
                                    &step_ast.ast_early_cutoff.languages,
                                );
                                (idx, key_res)
                            })
                            .await
                            .context("AST action key task panicked");
                            match ast_res {
                                Ok((idx, Ok(key_opt))) => {
                                    file_index = idx;
                                    key_opt
                                }
                                Ok((_idx, Err(e))) => {
                                    runner_err = Some(anyhow::Error::from(e));
                                    break 'dag_loop;
                                }
                                Err(err) => {
                                    runner_err = Some(err);
                                    break 'dag_loop;
                                }
                            }
                        } else {
                            None
                        };

                        // Check CAS Action Cache (Exact match first, then sound upstream-interface AST Early Cutoff).
                        // Only cache/replay passing (exit_code == 0) outcomes so transient or pre-fix failures
                        // cannot poison subsequent runs across identical step inputs.
                        if step.cache_policy != CachePolicy::Disabled {
                            let cached_hit = match self.cas.get_action_cache(&action_key).await {
                                Ok(Some(c)) if c.exit_code == 0 => Some((c, "EXACT_CAS")),
                                Ok(_) => {
                                    if let Some(ref ast_key) = ast_action_key {
                                        match self.cas.get_action_cache(ast_key).await {
                                            Ok(opt) => opt
                                                .filter(|c| c.exit_code == 0)
                                                .map(|c| (c, "AST_EARLY_CUTOFF")),
                                            Err(err) => {
                                                runner_err = Some(err);
                                                break 'dag_loop;
                                            }
                                        }
                                    } else {
                                        None
                                    }
                                }
                                Err(err) => {
                                    runner_err = Some(err);
                                    break 'dag_loop;
                                }
                            };

                            if let Some((cached, hit_kind)) = cached_hit {
                                let restored = match restore_cached_outputs(
                                    &self.cas,
                                    &ws.root,
                                    &cached.outputs,
                                )
                                .await
                                {
                                    Ok(ok) => ok,
                                    Err(err) => {
                                        runner_err = Some(err);
                                        break 'dag_loop;
                                    }
                                };
                                if restored {
                                    wave_dirty_paths
                                        .extend(cached.outputs.iter().map(|o| o.path.clone()));
                                    passed_steps.insert(step.id.clone());
                                    let output_digests = cached
                                        .outputs
                                        .iter()
                                        .map(|o| SlsaArtifactDigest {
                                            name: format!("step/{}/{}", step.id, o.path),
                                            sha256: o.cas_hash.clone(),
                                        })
                                        .collect();
                                    let summary = RunStepResult {
                                        step_id: step.id.clone(),
                                        state: "PASSED".to_string(),
                                        cache_hit: hit_kind.to_string(),
                                        duration_ms: 0,
                                        exit_code: cached.exit_code,
                                        flaky_detected: false,
                                        raw_log_cas_hash: cached.raw_log_cas_hash.clone(),
                                        runner_backend: "cas_cache".to_string(),
                                        vm_boot_ms: 0,
                                        worker_id: None,
                                        l1_cache_hits: 0,
                                        blobs_fetched: 0,
                                        output_digests,
                                        advisory: !step.blocking,
                                        queue_wait_ms: 0,
                                    };
                                    if let Some(dj) = &cached.distilled_json
                                        && let Ok(diag) =
                                            serde_json::from_str::<DistilledDiagnostics>(dj)
                                    {
                                        emit_run_event(
                                            tx,
                                            observer.as_ref(),
                                            pb::RunEvent {
                                                run_id: run_id.clone(),
                                                timestamp_unix_ms: unix_now_ms(),
                                                payload: Some(
                                                    pb::run_event::Payload::DiagnosticsReady(
                                                        pb::DiagnosticsReadyEvent {
                                                            step_id: step.id.clone(),
                                                            distilled_json: dj.clone(),
                                                            compression_ratio: diag
                                                                .compression
                                                                .compression_ratio,
                                                        },
                                                    ),
                                                ),
                                            },
                                        );
                                        all_diagnostics.push(diag);
                                    }
                                    emit_run_event(
                                        tx,
                                        observer.as_ref(),
                                        pb::RunEvent {
                                            run_id: run_id.clone(),
                                            timestamp_unix_ms: unix_now_ms(),
                                            payload: Some(pb::run_event::Payload::StepFinished(
                                                pb::StepFinishedEvent {
                                                    summary: Some(step_to_pb(&summary)),
                                                },
                                            )),
                                        },
                                    );
                                    step_results.push(summary);
                                    scheduler.on_step_passed(
                                        &step.id,
                                        &dag,
                                        &step_duration_estimates,
                                    );
                                    continue;
                                }
                            }
                        }

                        // Cache miss -> run in parallel within the wave
                        let runner = self.runner.clone();
                        let cas = self.cas.clone();
                        let secrets = self.secrets.clone();
                        let runtime_secrets = self.runtime_secrets.clone();
                        let release_token_provider = self.release_token_provider.clone();
                        let step_queue = self.step_queue.clone();
                        let metrics_step = self.metrics.clone();
                        let cancel_rx_step = options.clone();
                        let repo_id_step = sub.repo_id.clone();
                        let pr_key_step = step_pr_key.clone();
                        let effective_concurrency_group =
                            step.effective_concurrency_group().map(ToString::to_string);
                        let pipeline_group_limit =
                            step.effective_concurrency_limit(&dag.concurrency_limits);
                        let ws_root = ws.root.clone();
                        let run_id_c = run_id.clone();
                        let tx_c = tx.clone();
                        let observer_c = observer.clone();
                        let allow_cache_write = !force_high_risk_isolation;
                        let allow_compiler_cache_write = compute_allow_compiler_cache_write(
                            force_high_risk_isolation,
                            policy_eval,
                            &step,
                        );
                        let hydrate_cargo_target_seed = compute_hydrate_cargo_target_seed(
                            allow_compiler_cache_write,
                            authoritative_trunk_push,
                            sub.preapplied_diff,
                            sub.extra_files.is_empty(),
                            &sub.stages,
                            &step,
                        );
                        let dispatch_ctx = StepDispatchContext {
                            run_id: Some(run_id.clone()),
                            repo_id: sub.repo_id.clone(),
                            risk_level: dispatch_risk_level.clone(),
                            require_ephemeral_vm: force_high_risk_isolation,
                            file_hashes: file_index.files_arc(),
                            symlinks: file_index.symlinks_arc(),
                            upstream_inputs: upstream_inputs.clone(),
                            step_diff: if step_allows_diff {
                                step_diff.clone()
                            } else {
                                None
                            },
                            mutant_cache_seed: if step_allows_mutant_seed {
                                mutant_cache_seed.clone()
                            } else {
                                None
                            },
                            allow_compiler_cache_write,
                            hydrate_cargo_target_seed,
                            allow_warm_trunk_routing,
                            authoritative_release,
                            ephemeral_release_env: std::collections::BTreeMap::new(),
                            on_claimed: None,
                            concurrency_gate: None,
                        };
                        let wave_fail_rx_step = step
                            .cancel_on_wave_failure
                            .then(|| failure_cancel_rx.clone());

                        in_flight.spawn(async move {
                    let step_spawned_at = Instant::now();
                    let step_is_advisory = !step.blocking;
                    let concurrency_wait_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let prior_attempt_queue_wait_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let current_attempt_queue_wait_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let claimed_queue_wait_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let last_emitted_claim: Arc<std::sync::Mutex<Option<(String, String, u64)>>> =
                        Arc::new(std::sync::Mutex::new(None));

                    let use_deferred_gate = effective_concurrency_group.is_some()
                        && runner.supports_deferred_concurrency_gate();
                    let deferred_gate: Option<Arc<EngineConcurrencyGate>> =
                        if use_deferred_gate && let Some(ref group) = effective_concurrency_group {
                            Some(Arc::new(EngineConcurrencyGate {
                                step_queue: step_queue.clone(),
                                run_id: run_id_c.clone(),
                                repo_id: repo_id_step.clone(),
                                pr_key: pr_key_step.clone(),
                                step_id: step.id.clone(),
                                group: group.clone(),
                                pipeline_limit: pipeline_group_limit,
                                cancel_rx: cancel_rx_step.clone(),
                                wave_fail_rx: wave_fail_rx_step.clone(),
                                tx: tx_c.clone(),
                                observer: observer_c.clone(),
                                metrics: metrics_step.clone(),
                                concurrency_wait_ms: Arc::clone(&concurrency_wait_ms),
                                outcome: Arc::new(std::sync::Mutex::new(None)),
                            }))
                        } else {
                            None
                        };

                    let _concurrency_permit = if !use_deferred_gate
                        && let Some(ref group) = effective_concurrency_group
                    {
                        let tx_q = tx_c.clone();
                        let obs_q = observer_c.clone();
                        let run_id_q = run_id_c.clone();
                        let mut wave_fail_q = wave_fail_rx_step.clone();
                        let on_queued = |info: crate::engine::StepQueuedInfo| {
                            emit_run_event(
                                &tx_q,
                                obs_q.as_ref(),
                                pb::RunEvent {
                                    run_id: run_id_q.clone(),
                                    timestamp_unix_ms: unix_now_ms(),
                                    payload: Some(pb::run_event::Payload::StepQueued(
                                        pb::StepQueuedEvent {
                                            step_id: info.step_id,
                                            concurrency_group: info.group,
                                            queue_position: info.queue_position,
                                            reason: info.reason,
                                        },
                                    )),
                                },
                            );
                        };
                        let acquire_fut = step_queue.acquire(
                            StepQueueRequest {
                                run_id: run_id_c.clone(),
                                repo_id: repo_id_step.clone(),
                                pr_key: pr_key_step,
                                step_id: step.id.clone(),
                                group: group.clone(),
                                pipeline_limit: pipeline_group_limit,
                                queue_timeout: None,
                            },
                            cancel_rx_step.clone(),
                            &on_queued,
                        );
                        let permit = tokio::select! {
                            biased;
                            () = wait_for_shutdown(&mut wave_fail_q) => {
                                return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                                    cas: &cas,
                                    tx: &tx_c,
                                    observer: observer_c.as_ref(),
                                    run_id: &run_id_c,
                                    step_id: &step.id,
                                    runner_backend: runner.backend_name(),
                                    duration_ms: step_spawned_at.elapsed().as_millis() as u64,
                                    advisory: step_is_advisory,
                                }).await);
                            }
                            res = acquire_fut => res?,
                        };
                        let waited = permit.waited_ms();
                        metrics_step.record_queue_wait_ms(waited);
                        concurrency_wait_ms.store(waited, std::sync::atomic::Ordering::SeqCst);
                        Some(permit)
                    } else {
                        None
                    };

                    if cancel_rx_step.as_ref().is_some_and(|rx| *rx.borrow()) {
                        return Err(anyhow::Error::new(RunCancelledError {
                            reason: format!("run cancelled before starting step '{}'", step.id),
                        }));
                    }
                    if wave_fail_rx_step.as_ref().is_some_and(|rx| *rx.borrow()) {
                        return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                            cas: &cas,
                            tx: &tx_c,
                            observer: observer_c.as_ref(),
                            run_id: &run_id_c,
                            step_id: &step.id,
                            runner_backend: runner.backend_name(),
                            duration_ms: step_spawned_at.elapsed().as_millis() as u64,
                            advisory: step_is_advisory,
                        }).await);
                    }

                    struct ReleaseTokenRevokeGuard {
                        provider: Arc<dyn crate::engine::ReleaseTokenProvider>,
                        token: Option<String>,
                    }

                    impl ReleaseTokenRevokeGuard {
                        async fn revoke(mut self) {
                            if let Some(tok) = self.token.take() {
                                self.provider.revoke_release_token(&tok).await;
                            }
                        }
                    }

                    impl Drop for ReleaseTokenRevokeGuard {
                        fn drop(&mut self) {
                            if let Some(tok) = self.token.take()
                                && let Ok(handle) = tokio::runtime::Handle::try_current()
                            {
                                let provider = Arc::clone(&self.provider);
                                handle.spawn(async move {
                                    provider.revoke_release_token(&tok).await;
                                });
                            }
                        }
                    }

                    let mut dispatch_ctx = dispatch_ctx;
                    let mut release_token_guard: Option<ReleaseTokenRevokeGuard> = None;
                    if step_needs_release_github_token(authoritative_release, &step)
                        && let Some(ref provider) = release_token_provider
                    {
                        crate::github::validate_repo_slug(&repo_id_step).map_err(|e| {
                            anyhow::anyhow!(
                                "cannot mint ephemeral release token for invalid repo_id: {e}"
                            )
                        })?;
                        let minted = provider
                            .mint_release_token(&repo_id_step)
                            .await
                            .map_err(|e| {
                                anyhow::anyhow!(
                                    "{}",
                                    redact_str_dual(&secrets, &runtime_secrets, &e.to_string())
                                )
                            })?;
                        if !sumex_runner::validate_ephemeral_release_env_entry("GH_TOKEN", &minted)
                        {
                            provider.revoke_release_token(&minted).await;
                            anyhow::bail!(
                                "minted ephemeral GitHub release token failed validation"
                            );
                        }
                        if let Ok(mut vault) = runtime_secrets.write() {
                            vault.insert(
                                format!("EPHEMERAL_RELEASE_GH_TOKEN:{run_id_c}:{}", step.id),
                                minted.clone(),
                            );
                        }
                        dispatch_ctx
                            .ephemeral_release_env
                            .insert("GH_TOKEN".to_string(), minted.clone());
                        dispatch_ctx
                            .ephemeral_release_env
                            .insert("GH_REPO".to_string(), repo_id_step.clone());
                        info!(
                            run_id = %run_id_c,
                            repo_id = %repo_id_step,
                            step_id = %step.id,
                            "minted scoped ephemeral GitHub release token for step"
                        );
                        release_token_guard = Some(ReleaseTokenRevokeGuard {
                            provider: Arc::clone(provider),
                            token: Some(minted),
                        });
                    }
                    if let Some(ref gate) = deferred_gate {
                        dispatch_ctx.concurrency_gate = Some(
                            sumex_runner::StepConcurrencyGateHandle::new(gate.clone()),
                        );
                    }
                    {
                        let concurrency_wait_cb = Arc::clone(&concurrency_wait_ms);
                        let prior_wait_cb = Arc::clone(&prior_attempt_queue_wait_ms);
                        let current_wait_cb = Arc::clone(&current_attempt_queue_wait_ms);
                        let claimed_wait_cb = Arc::clone(&claimed_queue_wait_ms);
                        let last_claim_cb = Arc::clone(&last_emitted_claim);
                        let tx_claim = tx_c.clone();
                        let obs_claim = observer_c.clone();
                        let run_id_claim = run_id_c.clone();
                        let step_id_claim = step.id.clone();
                        dispatch_ctx.on_claimed =
                            Some(sumex_runner::StepClaimCallback::new(move |info| {
                                current_wait_cb.store(
                                    info.queue_wait_ms,
                                    std::sync::atomic::Ordering::SeqCst,
                                );
                                let runner_wait_ms = prior_wait_cb
                                    .load(std::sync::atomic::Ordering::SeqCst)
                                    .saturating_add(info.queue_wait_ms);
                                let total_wait_ms = concurrency_wait_cb
                                    .load(std::sync::atomic::Ordering::SeqCst)
                                    .saturating_add(runner_wait_ms);
                                claimed_wait_cb
                                    .store(total_wait_ms, std::sync::atomic::Ordering::SeqCst);
                                let worker_id = info.worker_id.unwrap_or_default();
                                let should_emit = {
                                    let mut prev = last_claim_cb
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner());
                                    let emit = match prev.as_ref() {
                                        None => true,
                                        Some((prev_backend, prev_worker, prev_wait)) => {
                                            prev_backend != &info.runner_backend
                                                || prev_worker != &worker_id
                                                || total_wait_ms > *prev_wait
                                        }
                                    };
                                    if emit {
                                        *prev = Some((
                                            info.runner_backend.clone(),
                                            worker_id.clone(),
                                            total_wait_ms,
                                        ));
                                    }
                                    emit
                                };
                                if should_emit {
                                    emit_run_event(
                                        &tx_claim,
                                        obs_claim.as_ref(),
                                        pb::RunEvent {
                                            run_id: run_id_claim.clone(),
                                            timestamp_unix_ms: unix_now_ms(),
                                            payload: Some(pb::run_event::Payload::StepStarted(
                                                pb::StepStartedEvent {
                                                    step_id: step_id_claim.clone(),
                                                    runner_backend: info.runner_backend,
                                                    vm_boot_ms: info.vm_boot_ms,
                                                    worker_id,
                                                    queue_wait_ms: total_wait_ms,
                                                },
                                            )),
                                        },
                                    );
                                }
                            }));
                    }

                    let retry_enabled =
                        step.flakiness.retry_on_fail && step.flakiness.max_retries > 0;
                    let mut reexecutions: u8 = 0;
                    let mut flaky_detected = false;
                    let mut attempt_logs: Vec<(String, i32, Vec<u8>, Vec<u8>)> = Vec::new();
                    let (exec, clean_stdout, clean_stderr) = if retry_enabled {
                        enum IsolatedAttemptOutcome {
                            Completed(
                                Box<sumex_runner::StepExecutionOutput>,
                                Vec<sumex_core::patch::CollectedOutput>,
                            ),
                            WaveCancelled,
                        }
                        struct IsolatedAttemptCtx<'a> {
                            runner: &'a Arc<dyn SandboxRunner>,
                            ws_root: &'a Path,
                            step: &'a sumex_core::StepSpec,
                            dispatch_ctx: &'a StepDispatchContext,
                            deferred_gate: Option<&'a Arc<EngineConcurrencyGate>>,
                            cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
                            wave_fail_rx: Option<tokio::sync::watch::Receiver<bool>>,
                            secrets: &'a sumex_policy::SecretVault,
                            runtime_secrets: &'a std::sync::RwLock<sumex_policy::SecretVault>,
                        }
                        async fn run_isolated_attempt(
                            mut ctx: IsolatedAttemptCtx<'_>,
                        ) -> anyhow::Result<IsolatedAttemptOutcome> {
                            let overlay = if ctx.runner.isolates_workspace() {
                                None
                            } else {
                                let ws_buf = ctx.ws_root.to_path_buf();
                                Some(
                                    tokio::task::spawn_blocking(move || {
                                        sumex_runner::OverlayMount::mount_or_copy(&ws_buf)
                                    })
                                    .await
                                    .context("overlay mount task panicked")??,
                                )
                            };
                            let exec_root = overlay
                                .as_ref()
                                .map(|o| o.merged_dir.as_path())
                                .unwrap_or(ctx.ws_root);
                            let out = tokio::select! {
                                biased;
                                () = wait_for_shutdown(&mut ctx.cancel_rx) => {
                                    if let Some(ov) = overlay {
                                        let _ = ov.unmount_async().await;
                                    }
                                    return Err(anyhow::Error::new(RunCancelledError {
                                        reason: format!("run cancelled during step '{}'", ctx.step.id),
                                    }));
                                }
                                () = wait_for_shutdown(&mut ctx.wave_fail_rx) => {
                                    if let Some(ov) = overlay {
                                        let _ = ov.unmount_async().await;
                                    }
                                    return Ok(IsolatedAttemptOutcome::WaveCancelled);
                                }
                                res = ctx.runner.execute_step_with_context(exec_root, ctx.step, ctx.dispatch_ctx) => {
                                    match res {
                                        Ok(out) => out,
                                        Err(e) => {
                                            if let Some(ov) = overlay {
                                                let _ = ov.unmount_async().await;
                                            }
                                            if let Some(gate_out) = ctx
                                                .deferred_gate
                                                .and_then(|g| g.take_outcome())
                                            {
                                                match gate_out {
                                                    EngineGateOutcome::WaveCancelled => {
                                                        return Ok(
                                                            IsolatedAttemptOutcome::WaveCancelled,
                                                        );
                                                    }
                                                    EngineGateOutcome::Cancelled(reason) => {
                                                        return Err(anyhow::Error::new(
                                                            RunCancelledError { reason },
                                                        ));
                                                    }
                                                    EngineGateOutcome::QueueFull {
                                                        group,
                                                        max_depth,
                                                    } => {
                                                        return Err(anyhow::Error::new(
                                                            QueueFullError { group, max_depth },
                                                        ));
                                                    }
                                                }
                                            }
                                            return Err(anyhow::anyhow!(
                                                "{}",
                                                redact_str_dual(
                                                    ctx.secrets,
                                                    ctx.runtime_secrets,
                                                    &e.to_string()
                                                )
                                            ));
                                        }
                                    }
                                }
                            };
                            let collected = if out.exit_code == 0 && !ctx.step.outputs.is_empty() {
                                let exec_root_buf = exec_root.to_path_buf();
                                let outputs_owned = ctx.step.outputs.clone();
                                tokio::task::spawn_blocking(move || {
                                    let res = sumex_core::patch::collect_declared_output_files(
                                        &exec_root_buf,
                                        &outputs_owned,
                                    );
                                    if let Some(mut ov) = overlay {
                                        let _ = ov.unmount();
                                    }
                                    res
                                })
                                .await
                                .context("collect isolated outputs task panicked")??
                            } else {
                                if let Some(ov) = overlay {
                                    let _ = ov.unmount_async().await;
                                }
                                Vec::new()
                            };
                            Ok(IsolatedAttemptOutcome::Completed(Box::new(out), collected))
                        }

                        let (first_exec, first_outputs) =
                            match run_isolated_attempt(IsolatedAttemptCtx {
                                runner: &runner,
                                ws_root: &ws_root,
                                step: &step,
                                dispatch_ctx: &dispatch_ctx,
                                deferred_gate: deferred_gate.as_ref(),
                                cancel_rx: cancel_rx_step.clone(),
                                wave_fail_rx: wave_fail_rx_step.clone(),
                                secrets: &secrets,
                                runtime_secrets: &runtime_secrets,
                            })
                            .await?
                            {
                                IsolatedAttemptOutcome::Completed(out, outputs) => (*out, outputs),
                                IsolatedAttemptOutcome::WaveCancelled => {
                                    return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                                        cas: &cas,
                                        tx: &tx_c,
                                        observer: observer_c.as_ref(),
                                        run_id: &run_id_c,
                                        step_id: &step.id,
                                        runner_backend: runner.backend_name(),
                                        duration_ms: step_spawned_at.elapsed().as_millis() as u64,
                                        advisory: step_is_advisory,
                                    })
                                    .await);
                                }
                            };
                        record_step_cache_telemetry(&metrics_step, &first_exec);
                        let first_out =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stdout);
                        let first_err =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stderr);
                        let mut total_duration_ms = first_exec.duration_ms;
                        let mut total_vm_boot_ms = first_exec.vm_boot_ms;
                        attempt_logs.push((
                            format!("attempt 1/{}", step.flakiness.max_retries.saturating_add(1)),
                            first_exec.exit_code,
                            first_out.clone(),
                            first_err.clone(),
                        ));

                        let mut chosen_exec = first_exec;
                        let mut chosen_stdout = first_out;
                        let mut chosen_stderr = first_err;
                        let mut winning_outputs = if chosen_exec.exit_code == 0 {
                            Some(first_outputs)
                        } else {
                            None
                        };

                        if chosen_exec.exit_code != 0 {
                            for retry_idx in 1..=step.flakiness.max_retries {
                                let prev_wait = current_attempt_queue_wait_ms
                                    .swap(0, std::sync::atomic::Ordering::SeqCst);
                                prior_attempt_queue_wait_ms
                                    .fetch_add(prev_wait, std::sync::atomic::Ordering::SeqCst);
                                reexecutions = reexecutions.saturating_add(1);
                                let (retry_exec, retry_outputs) =
                                    match run_isolated_attempt(IsolatedAttemptCtx {
                                        runner: &runner,
                                        ws_root: &ws_root,
                                        step: &step,
                                        dispatch_ctx: &dispatch_ctx,
                                        deferred_gate: deferred_gate.as_ref(),
                                        cancel_rx: cancel_rx_step.clone(),
                                        wave_fail_rx: wave_fail_rx_step.clone(),
                                        secrets: &secrets,
                                        runtime_secrets: &runtime_secrets,
                                    })
                                    .await?
                                    {
                                        IsolatedAttemptOutcome::Completed(out, outputs) => {
                                            (*out, outputs)
                                        }
                                        IsolatedAttemptOutcome::WaveCancelled => {
                                            return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                                                cas: &cas,
                                                tx: &tx_c,
                                                observer: observer_c.as_ref(),
                                                run_id: &run_id_c,
                                                step_id: &step.id,
                                                runner_backend: runner.backend_name(),
                                                duration_ms: step_spawned_at.elapsed().as_millis()
                                                    as u64,
                                                advisory: step_is_advisory,
                                            })
                                        .await);
                                    }
                                };
                                record_step_cache_telemetry(&metrics_step, &retry_exec);
                                total_duration_ms =
                                    total_duration_ms.saturating_add(retry_exec.duration_ms);
                                total_vm_boot_ms =
                                    total_vm_boot_ms.saturating_add(retry_exec.vm_boot_ms);
                                let r_out = redact_bytes_dual(
                                    &secrets,
                                    &runtime_secrets,
                                    &retry_exec.stdout,
                                );
                                let r_err = redact_bytes_dual(
                                    &secrets,
                                    &runtime_secrets,
                                    &retry_exec.stderr,
                                );
                                attempt_logs.push((
                                    format!("retry {retry_idx}/{}", step.flakiness.max_retries),
                                    retry_exec.exit_code,
                                    r_out.clone(),
                                    r_err.clone(),
                                ));
                                if retry_exec.exit_code == 0 {
                                    flaky_detected = true;
                                    chosen_exec = retry_exec;
                                    chosen_stdout = r_out;
                                    chosen_stderr = r_err;
                                    winning_outputs = Some(retry_outputs);
                                    break;
                                }
                            }
                        }

                        if let Some(collected) = winning_outputs
                            && !collected.is_empty()
                        {
                            let ws_root_out = ws_root.clone();
                            tokio::task::spawn_blocking(move || {
                                sumex_core::patch::write_declared_outputs(&ws_root_out, &collected)
                            })
                            .await
                            .context("write isolated declared outputs task panicked")??;
                        }
                        chosen_exec.duration_ms = total_duration_ms;
                        chosen_exec.vm_boot_ms = total_vm_boot_ms;
                        (chosen_exec, chosen_stdout, chosen_stderr)
                    } else {
                        let mut wave_fail_exec = wave_fail_rx_step.clone();
                        let mut cancel_rx_exec = cancel_rx_step.clone();
                        let first_exec = tokio::select! {
                            biased;
                            () = wait_for_shutdown(&mut cancel_rx_exec) => {
                                return Err(anyhow::Error::new(RunCancelledError {
                                    reason: format!("run cancelled during step '{}'", step.id),
                                }));
                            }
                            () = wait_for_shutdown(&mut wave_fail_exec) => {
                                return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                                    cas: &cas,
                                    tx: &tx_c,
                                    observer: observer_c.as_ref(),
                                    run_id: &run_id_c,
                                    step_id: &step.id,
                                    runner_backend: runner.backend_name(),
                                    duration_ms: step_spawned_at.elapsed().as_millis() as u64,
                                    advisory: step_is_advisory,
                                }).await);
                            }
                            res = runner.execute_step_with_context(&ws_root, &step, &dispatch_ctx) => {
                                match res {
                                    Ok(out) => out,
                                    Err(e) => {
                                        if let Some(gate_out) = deferred_gate
                                            .as_ref()
                                            .and_then(|g| g.take_outcome())
                                        {
                                            match gate_out {
                                                EngineGateOutcome::WaveCancelled => {
                                                    return Ok(emit_wave_cancelled_step(
                                                        WaveCancelNotice {
                                                            cas: &cas,
                                                            tx: &tx_c,
                                                            observer: observer_c.as_ref(),
                                                            run_id: &run_id_c,
                                                            step_id: &step.id,
                                                            runner_backend: runner.backend_name(),
                                                            duration_ms: step_spawned_at
                                                                .elapsed()
                                                                .as_millis()
                                                                as u64,
                                                            advisory: step_is_advisory,
                                                        },
                                                    )
                                                    .await);
                                                }
                                                EngineGateOutcome::Cancelled(reason) => {
                                                    return Err(anyhow::Error::new(
                                                        RunCancelledError { reason },
                                                    ));
                                                }
                                                EngineGateOutcome::QueueFull {
                                                    group,
                                                    max_depth,
                                                } => {
                                                    return Err(anyhow::Error::new(
                                                        QueueFullError { group, max_depth },
                                                    ));
                                                }
                                            }
                                        }
                                        return Err(anyhow::anyhow!(
                                            "{}",
                                            redact_str_dual(
                                                &secrets,
                                                &runtime_secrets,
                                                &e.to_string()
                                            )
                                        ));
                                    }
                                }
                            }
                        };
                        // Redact any Control Plane secrets or token patterns BEFORE storing in CAS or distilling
                        record_step_cache_telemetry(&metrics_step, &first_exec);
                        let clean_stdout =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stdout);
                        let clean_stderr =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stderr);
                        (first_exec, clean_stdout, clean_stderr)
                    };

                    if let Some(guard) = release_token_guard.take() {
                        guard.revoke().await;
                    }

                    let raw_combined = if reexecutions == 0 {
                        let mut buf =
                            Vec::with_capacity(clean_stdout.len() + clean_stderr.len() + 1);
                        buf.extend_from_slice(&clean_stdout);
                        if !clean_stderr.is_empty() {
                            buf.push(b'\n');
                            buf.extend_from_slice(&clean_stderr);
                        }
                        buf
                    } else {
                        let mut buf = Vec::new();
                        for (idx, (label, exit_code, out, err)) in attempt_logs.iter().enumerate() {
                            if idx > 0 {
                                buf.push(b'\n');
                            }
                            buf.extend_from_slice(
                                format!("--- [sumex] {label} (exit_code={exit_code}) ---\n")
                                    .as_bytes(),
                            );
                            buf.extend_from_slice(out);
                            if !err.is_empty() {
                                if !out.is_empty() && !out.ends_with(b"\n") {
                                    buf.push(b'\n');
                                }
                                buf.extend_from_slice(err);
                            }
                        }
                        buf
                    };
                    let raw_log_hash = cas.put_blob(&raw_combined).await?;

                    let passed = exec.exit_code == 0;
                    let mut distilled_opt: Option<DistilledDiagnostics> = None;
                    let mut distilled_json: Option<String> = None;
                    let should_distill =
                        !passed || step.distiller == sumex_core::DistillerKind::Sarif;

                    if should_distill {
                        let ws_root_distill = ws_root.clone();
                        let workdir_distill = step.workdir.clone();
                        let run_id_distill = run_id_c.clone();
                        let step_id_distill = step.id.clone();
                        let distiller_kind = step.distiller;
                        let raw_log_hash_distill = raw_log_hash.clone();
                        let mut diag = tokio::task::spawn_blocking(move || {
                            let diag_ws = sumex_runner::resolve_contained_workdir(
                                &ws_root_distill,
                                &workdir_distill,
                            )
                            .unwrap_or(ws_root_distill);
                            distill_output(&DistillRequest {
                                run_id: &run_id_distill,
                                step_id: &step_id_distill,
                                kind: &distiller_kind,
                                raw_stdout: &clean_stdout,
                                raw_stderr: &clean_stderr,
                                raw_log_cas_hash: &raw_log_hash_distill,
                                workspace_root: Some(&diag_ws),
                                max_diagnostics: DEFAULT_STEP_STORED_MAX_DIAGNOSTICS,
                                max_tokens: None,
                            })
                        })
                        .await
                        .context("distill_output task panicked")?;
                        let trimmed_wd = step.workdir.trim();
                        diag.workdir =
                            (!trimmed_wd.is_empty() && trimmed_wd != "." && trimmed_wd != "./")
                                .then(|| trimmed_wd.to_string());
                        diag.flakiness.reexecutions = reexecutions;
                        diag.flakiness.flaky_detected = flaky_detected;
                        diag.flakiness.verified_deterministic = !flaky_detected;
                        redact_diagnostics_with(&mut diag, |s| {
                            redact_str_dual(&secrets, &runtime_secrets, s)
                        });

                        if !passed || !diag.diagnostics.is_empty() {
                            let dj = serde_json::to_string(&diag)?;
                            emit_run_event(
                                &tx_c,
                                observer_c.as_ref(),
                                pb::RunEvent {
                                    run_id: run_id_c.clone(),
                                    timestamp_unix_ms: unix_now_ms(),
                                    payload: Some(pb::run_event::Payload::DiagnosticsReady(
                                        pb::DiagnosticsReadyEvent {
                                            step_id: step.id.clone(),
                                            distilled_json: dj.clone(),
                                            compression_ratio: diag.compression.compression_ratio,
                                        },
                                    )),
                                },
                            );
                            distilled_json = Some(dj);
                            distilled_opt = Some(diag);
                        }
                    }

                    let (output_digests, written_outputs) = if passed {
                        let collected_outputs = if allow_cache_write
                            && step.cache_policy == CachePolicy::ReadWrite
                            && !flaky_detected
                        {
                            let cached_outputs =
                                collect_and_store_outputs(&cas, &ws_root, &step.outputs).await?;
                            let entry = ActionCacheEntry {
                                action_key,
                                exit_code: exec.exit_code,
                                raw_log_cas_hash: raw_log_hash.clone(),
                                distilled_json: distilled_json.clone(),
                                duration_ms: exec.duration_ms,
                                outputs: cached_outputs.clone(),
                            };
                            if let Err(err) = cas.put_action_cache(&entry).await {
                                warn!(
                                    run_id = %run_id_c,
                                    step_id = %step.id,
                                    error = %err,
                                    "failed persisting exact action cache entry"
                                );
                            }

                            if let Some(ast_key) = ast_action_key {
                                let ast_entry = ActionCacheEntry {
                                    action_key: ast_key,
                                    exit_code: exec.exit_code,
                                    raw_log_cas_hash: raw_log_hash.clone(),
                                    distilled_json,
                                    duration_ms: exec.duration_ms,
                                    outputs: cached_outputs.clone(),
                                };
                                if let Err(err) = cas.put_action_cache(&ast_entry).await {
                                    warn!(
                                        run_id = %run_id_c,
                                        step_id = %step.id,
                                        error = %err,
                                        "failed persisting AST action cache entry"
                                    );
                                }
                            }
                            cached_outputs
                        } else if !step.outputs.is_empty() {
                            collect_and_store_outputs(&cas, &ws_root, &step.outputs).await?
                        } else {
                            Vec::new()
                        };
                        let paths: Vec<String> =
                            collected_outputs.iter().map(|o| o.path.clone()).collect();
                        let digests = collected_outputs
                            .iter()
                            .map(|o| SlsaArtifactDigest {
                                name: format!("step/{}/{}", step.id, o.path),
                                sha256: o.cas_hash.clone(),
                            })
                            .collect();
                        (digests, paths)
                    } else {
                        (Vec::new(), Vec::new())
                    };
                    let mutated_in_place =
                        step_mutated_in_place(retry_enabled, runner.isolates_workspace());

                    let summary = RunStepResult {
                        step_id: step.id.clone(),
                        state: step_terminal_state(passed, step.blocking).to_string(),
                        cache_hit: "NONE".to_string(),
                        duration_ms: exec.duration_ms,
                        exit_code: exec.exit_code,
                        flaky_detected,
                        raw_log_cas_hash: raw_log_hash,
                        runner_backend: exec.runner_backend,
                        vm_boot_ms: exec.vm_boot_ms,
                        worker_id: exec.worker_id,
                        l1_cache_hits: exec.l1_cache_hits,
                        blobs_fetched: exec.blobs_fetched,
                        output_digests,
                        advisory: step_is_advisory,
                        queue_wait_ms: claimed_queue_wait_ms
                            .load(std::sync::atomic::Ordering::SeqCst),
                    };

                    emit_run_event(
                        &tx_c,
                        observer_c.as_ref(),
                        pb::RunEvent {
                            run_id: run_id_c.clone(),
                            timestamp_unix_ms: unix_now_ms(),
                            payload: Some(pb::run_event::Payload::StepFinished(
                                pb::StepFinishedEvent {
                                    summary: Some(step_to_pb(&summary)),
                                },
                            )),
                        },
                    );

                    let mutant_updates = if allow_compiler_cache_write && !flaky_detected {
                        exec.mutant_cache_updates
                    } else {
                        Vec::new()
                    };

                    Ok::<
                        (
                            RunStepResult,
                            Option<DistilledDiagnostics>,
                            Vec<String>,
                            bool,
                            Vec<u8>,
                        ),
                        anyhow::Error,
                    >((
                        summary,
                        distilled_opt,
                        written_outputs,
                        mutated_in_place,
                        mutant_updates,
                    ))
                });
                    }
                    if runner_err.is_some() {
                        break;
                    }
                }
            }
            if runner_err.is_some() {
                break;
            }
            if in_flight.is_empty() {
                break;
            }
            let joined = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut cancel_rx_run) => {
                    runner_err = Some(anyhow::Error::new(RunCancelledError {
                        reason: "run superseded while executing DAG".to_string(),
                    }));
                    break;
                }
                joined = in_flight.join_next() => joined,
            };
            let Some(joined) = joined else {
                break;
            };
            match joined {
                Ok(Ok((summary, diag_opt, written_outputs, mutated_in_place, mutant_updates))) => {
                    if mutated_in_place {
                        wave_requires_full_scan = true;
                    } else {
                        wave_dirty_paths.extend(written_outputs);
                    }
                    if summary.state == "PASSED" {
                        passed_steps.insert(summary.step_id.clone());
                        if !mutant_updates.is_empty() {
                            pending_mutant_updates.push(mutant_updates);
                        }
                        if !any_failed {
                            scheduler.on_step_passed(
                                &summary.step_id,
                                &dag,
                                &step_duration_estimates,
                            );
                        }
                    } else if summary.state != "CANCELLED" && summary.state != "ADVISORY_FAILED" {
                        any_failed = true;
                        scheduler.clear_ready();
                        let _ = failure_cancel_tx.send(true);
                    }
                    if let Some(d) = diag_opt {
                        self.compression_ratio_hist
                            .record(d.compression.compression_ratio, &[]);
                        all_diagnostics.push(d);
                    }
                    step_results.push(summary);
                }
                Ok(Err(step_err)) => {
                    runner_err = Some(step_err);
                    break;
                }
                Err(join_err) => {
                    runner_err = Some(anyhow::anyhow!("step worker task failed: {join_err}"));
                    break;
                }
            }
        }
        if let Some(err) = runner_err {
            in_flight.abort_all();
            while in_flight.join_next().await.is_some() {}
            return Err(WaveFailure {
                err,
                step_results,
                diagnostics: all_diagnostics,
                dag: Some(Box::new(dag)),
            });
        }
        // Commit per-mutant cache updates ONLY when the entire DAG passed
        // so `--baseline skip` cannot poison L2 mutant_cache when any step fails.
        if !any_failed {
            for raw in pending_mutant_updates {
                let entries = decode_mutant_cache_updates(&raw, &sub.repo_id, 10_000);
                if !entries.is_empty() {
                    let _ = self.cas.put_mutant_outcomes(&entries).await;
                }
            }
        }

        // 3. Optional LLM-as-a-Judge Evals (OpenAI-compatible endpoint)
        let mut eval_verdicts = Vec::new();
        if !any_failed && !dag.evals.is_empty() {
            if let Some(eval_client) = &self.eval_client {
                let raw_summary_json = serde_json::to_string(&step_results).unwrap_or_default();
                let redacted_summary_json = self.redact_str(&raw_summary_json);
                let redacted_diff = self.redact_str(&sub.unified_diff);
                for eval_spec in &dag.evals {
                    if !eval_should_run(eval_spec, &dag, sub, &passed_steps) {
                        continue;
                    }
                    let mut redacted_spec = eval_spec.clone();
                    redacted_spec.rubric = self.redact_str(&eval_spec.rubric);
                    match eval_client
                        .run_eval(&redacted_spec, &redacted_diff, &redacted_summary_json)
                        .await
                    {
                        Ok(mut verdict) => {
                            verdict.reasoning = self.redact_str(&verdict.reasoning);
                            if eval_spec.blocking && !verdict.passed {
                                any_failed = true;
                            }
                            eval_verdicts.push(verdict);
                        }
                        Err(e) => {
                            let redacted_err = self.redact_str(&format!("eval error: {e}"));
                            warn!(eval_id = %eval_spec.id, error = %redacted_err, "LLM-as-a-Judge eval failed");
                            if eval_spec.blocking {
                                any_failed = true;
                            }
                            eval_verdicts.push(EvalVerdict {
                                eval_id: eval_spec.id.clone(),
                                model: eval_client.model().to_string(),
                                passed: false,
                                score: 0.0,
                                reasoning: redacted_err,
                            });
                        }
                    }
                }
            } else {
                for eval_spec in &dag.evals {
                    if !eval_should_run(eval_spec, &dag, sub, &passed_steps) {
                        continue;
                    }
                    let reasoning = if eval_spec.blocking {
                        any_failed = true;
                        warn!(
                            eval_id = %eval_spec.id,
                            "blocking evalStep failed closed because --eval-endpoint is not configured"
                        );
                        "SKIPPED (unconfigured): blocking evalStep requires --eval-endpoint (SUMEX_EVAL_ENDPOINT)"
                    } else {
                        "SKIPPED (unconfigured): advisory evalStep skipped because --eval-endpoint (SUMEX_EVAL_ENDPOINT) is not configured"
                    };
                    eval_verdicts.push(EvalVerdict {
                        eval_id: eval_spec.id.clone(),
                        model: "unconfigured".to_string(),
                        passed: false,
                        score: 0.0,
                        reasoning: reasoning.to_string(),
                    });
                }
            }
        }

        Ok(DagExecutionOutcome {
            dag,
            pipeline_sha256,
            step_results,
            diagnostics: all_diagnostics,
            eval_verdicts,
            any_failed,
        })
    }
}
