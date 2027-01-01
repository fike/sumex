// SPDX-License-Identifier: Apache-2.0

use super::*;

impl K8sSandboxPoolRunner {
    pub(in crate::cluster) async fn connect_ephemeral_worker(
        &self,
        pod_ip: &str,
    ) -> Result<pb::worker_node_service_client::WorkerNodeServiceClient<Channel>, RunnerError> {
        let parsed_ip = validate_pod_ip(pod_ip).map_err(|e| RunnerError::Remote(e.to_string()))?;
        let endpoint = format_grpc_endpoint(
            &parsed_ip.to_string(),
            self.cfg.worker_port,
            self.grpc_client_tls.is_some(),
        );
        let mut shutdown_rx = self.shutdown_rx.clone();
        let deadline = Instant::now() + self.cfg.claim_timeout;
        let mut backoff = Duration::from_millis(25);
        let mut last_err;
        loop {
            if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(RunnerError::Remote(format!(
                    "server shutting down while connecting ephemeral Kata pod worker {endpoint}"
                )));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let connect_timeout =
                Duration::from_secs(3).min(remaining.max(Duration::from_millis(100)));
            match configure_grpc_endpoint_with_tls(
                &endpoint,
                MAX_EXECUTE_RPC_TIMEOUT,
                self.grpc_client_tls.as_ref(),
            )
            .map_err(|e| RunnerError::Remote(format!("invalid endpoint {endpoint}: {e}")))?
            .connect_timeout(connect_timeout)
            .connect()
            .await
            {
                Ok(ch) => {
                    return Ok(
                        pb::worker_node_service_client::WorkerNodeServiceClient::new(ch)
                            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
                    );
                }
                Err(e) => {
                    last_err = e.to_string();
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let sleep_for =
                        crate::http_util::jittered_backoff(backoff, Duration::from_secs(1))
                            .min(deadline.saturating_duration_since(now));
                    tokio::select! {
                        biased;
                        () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {
                            return Err(RunnerError::Remote(format!(
                                "server shutting down while connecting ephemeral Kata pod worker {endpoint}"
                            )));
                        }
                        () = tokio::time::sleep(sleep_for) => {}
                    }
                    backoff = backoff.saturating_mul(2).min(Duration::from_secs(1));
                }
            }
        }
        Err(RunnerError::Remote(format!(
            "connect ephemeral Kata pod worker {endpoint}: {last_err}"
        )))
    }

    pub(in crate::cluster) async fn probe_worker_ping(
        &self,
        client: &pb::worker_node_service_client::WorkerNodeServiceClient<Channel>,
    ) -> Option<u32> {
        let mut client = client.clone();
        let mut ping_req = with_bearer_auth(
            pb::WorkerPingRequest {},
            self.cfg.worker_auth_token.as_deref(),
        )
        .ok()?;
        ping_req.set_timeout(PING_RPC_TIMEOUT.min(LEASE_PROBE_CONNECT_TIMEOUT));
        let inner = client.ping(ping_req).await.ok()?.into_inner();
        inner.ready.then_some(inner.max_slots)
    }

    pub(in crate::cluster) async fn probe_existing_claim_ping(
        &self,
        candidate: &ActiveRunClaim,
    ) -> bool {
        if self.probe_worker_ping(&candidate.client).await.is_some() {
            return true;
        }
        if candidate.in_flight_steps.load(Ordering::Acquire) > 1 {
            tokio::time::sleep(self.probe_retry_delay).await;
            return self.probe_worker_ping(&candidate.client).await.is_some();
        }
        false
    }

    #[cfg(test)]
    pub(in crate::cluster) async fn acquire_new_active_claim(
        &self,
        probe_slots: bool,
    ) -> Result<(ActiveRunClaim, u64), RunnerError> {
        self.acquire_new_active_claim_with_permit(probe_slots, None)
            .await
    }

    pub(in crate::cluster) fn circuit_open_err(
        &self,
        failures: u32,
        remaining: Duration,
    ) -> RunnerError {
        self.record_claim_error("circuit_open");
        RunnerError::Remote(format!(
            "Pool B availability circuit breaker open after {failures} consecutive failures (retry in {}ms) — agent-sandbox-controller or SandboxWarmPool unavailable",
            remaining.as_millis()
        ))
    }

    pub(in crate::cluster) async fn acquire_new_active_claim_with_permit(
        &self,
        probe_slots: bool,
        pre_acquired_permit: Option<OwnedSemaphorePermit>,
    ) -> Result<(ActiveRunClaim, u64), RunnerError> {
        let claim_permit = match pre_acquired_permit {
            Some(permit) => permit,
            None => {
                if let Err((failures, remaining)) = self.circuit_breaker.check_open(Instant::now())
                {
                    return Err(self.circuit_open_err(failures, remaining));
                }
                self.acquire_claim_permit().await?
            }
        };
        let _probe_guard = match self
            .circuit_breaker
            .try_acquire_circuit_slot(Instant::now())
        {
            Ok(g) => g,
            Err((failures, remaining)) => {
                drop(claim_permit);
                self.global_permit_notify.notify_waiters();
                return Err(self.circuit_open_err(failures, remaining));
            }
        };
        let claim_name = format!(
            "sumex-claim-{}",
            Ulid::generate().to_string().to_lowercase()
        );
        let t_boot = Instant::now();
        let in_flight_guard = ClaimsInFlightGuard::enter(self.claims_in_flight.clone());
        let mut claim_guard = SandboxClaimGuard::new(
            self.client.clone(),
            self.claim_item_url(&claim_name),
            self.tokens.clone(),
            claim_name.clone(),
        )
        .with_cleanup_tasks(self.cleanup_tasks.clone())
        .with_live_claims(Arc::clone(&self.live_claim_names))
        .with_permit(claim_permit)
        .with_permit_notify(Arc::clone(&self.global_permit_notify));
        let record_cb_failure = |this: &Self| {
            if !this.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                this.circuit_breaker.record_failure(Instant::now());
            }
        };
        if let Err(err) = self
            .create_claim_guarded(&claim_name, &mut claim_guard)
            .await
        {
            record_cb_failure(self);
            self.record_claim_error("api_error");
            if claim_guard.armed {
                claim_guard.cleanup().await;
            }
            return Err(err);
        }
        let (sandbox_name, pod_ip) = match self.wait_for_claim_pod_ip(&claim_name).await {
            Ok(pair) => pair,
            Err(err) => {
                record_cb_failure(self);
                let msg = err.to_string();
                let reason = if msg.contains("unreconciled") {
                    "unreconciled"
                } else if msg.contains("failed scheduling") {
                    "unschedulable"
                } else if msg.contains("did not become Ready") {
                    "timeout"
                } else {
                    "api_error"
                };
                self.record_claim_error(reason);
                claim_guard.cleanup().await;
                return Err(err);
            }
        };
        let client = match self.connect_ephemeral_worker(&pod_ip).await {
            Ok(c) => c,
            Err(err) => {
                record_cb_failure(self);
                self.record_claim_error("api_error");
                claim_guard.cleanup().await;
                return Err(err);
            }
        };
        let dispatch_slots = if probe_slots {
            match self.probe_worker_ping(&client).await {
                Some(max_slots) => {
                    self.circuit_breaker.record_success();
                    Some(dispatch_slots_for_worker(max_slots))
                }
                None => {
                    record_cb_failure(self);
                    self.record_claim_error("unready");
                    claim_guard.cleanup().await;
                    return Err(RunnerError::Remote(format!(
                        "ephemeral Kata pod worker {sandbox_name} failed readiness ping"
                    )));
                }
            }
        } else {
            self.circuit_breaker.record_success();
            Some(dispatch_slots_for_worker(1))
        };
        let vm_boot_ms = t_boot.elapsed().as_millis() as u64;
        self.record_claim_ready_ms(vm_boot_ms);
        Ok((
            ActiveRunClaim {
                claim_name,
                sandbox_name,
                client,
                dispatch_slots,
                in_flight_steps: Arc::new(AtomicUsize::new(0)),
                draining_for_yield: AtomicBool::new(false),
                evict_when_idle: AtomicBool::new(false),
                in_flight_guard: std::sync::Mutex::new(Some(in_flight_guard)),
                guard: std::sync::Mutex::new(Some(claim_guard)),
            },
            vm_boot_ms,
        ))
    }

    pub(in crate::cluster) async fn execute_rpc_on_client(
        &self,
        mut client: pb::worker_node_service_client::WorkerNodeServiceClient<Channel>,
        args: RemoteStepRpcArgs<'_>,
    ) -> Result<StepExecutionOutput, ExecuteRpcError> {
        let RemoteStepRpcArgs {
            sandbox_name,
            workspace_root,
            step,
            ctx,
            files,
            ws_token,
            vm_boot_ms,
            execute_timeout,
        } = args;
        let step_json = serde_json::to_string(step).map_err(|e| ExecuteRpcError {
            err: RunnerError::Remote(format!("serialize StepSpec: {e}")),
            fatal_pod_loss: false,
        })?;
        let (unified_diff, has_unified_diff) =
            encode_step_diff_for_rpc(step, ctx).map_err(|err| ExecuteRpcError {
                err,
                fatal_pod_loss: false,
            })?;
        let (mutant_cache_seed, has_mutant_cache) = encode_mutant_cache_seed_for_rpc(step, ctx)
            .map_err(|err| ExecuteRpcError {
                err,
                fatal_pod_loss: false,
            })?;
        let req_run_id = ctx
            .run_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| ws_token.clone());
        let ephemeral_release_env: HashMap<String, String> = if ctx.authoritative_release
            && sumex_runner::step_allows_ephemeral_release_env(step, ctx.require_ephemeral_vm)
        {
            ctx.ephemeral_release_env
                .iter()
                .filter(|(k, v)| sumex_runner::validate_ephemeral_release_env_entry(k, v))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        } else {
            HashMap::new()
        };
        let mut rpc_req = with_bearer_auth(
            pb::ExecuteRemoteStepRequest {
                run_id: req_run_id,
                workspace_token: ws_token,
                control_plane_endpoint: self.cfg.control_plane_advertise_url.clone(),
                files,
                step_spec_json: step_json,
                unified_diff,
                has_unified_diff,
                repo_id: ctx.repo_id.clone(),
                risk_level: ctx.risk_level.clone(),
                // Pool B sandboxes are strictly untrusted/ephemeral: never write shared caches or seeds.
                allow_compiler_cache_write: false,
                hydrate_cargo_target_seed: false,
                mutant_cache_seed,
                has_mutant_cache,
                ephemeral_release_env,
            },
            self.cfg.worker_auth_token.as_deref(),
        )
        .map_err(|e| ExecuteRpcError {
            err: RunnerError::Remote(e.to_string()),
            fatal_pod_loss: false,
        })?;
        rpc_req.set_timeout(execute_timeout);
        let resp = match client.execute_remote_step(rpc_req).await {
            Ok(r) => r.into_inner(),
            Err(e) => {
                let fatal = is_fatal_pod_loss_status(&e);
                let should_probe_oom = fatal || e.code() == tonic::Code::Unknown;
                if should_probe_oom
                    && let Ok(Some(oom)) = tokio::time::timeout(
                        POD_OOM_INSPECT_TIMEOUT,
                        self.inspect_pod_oom_killed(sandbox_name),
                    )
                    .await
                {
                    let exit_part = oom
                        .exit_code
                        .map(|c| format!(", exit_code={c}"))
                        .unwrap_or_default();
                    let limit_part = oom
                        .memory_limit
                        .as_deref()
                        .map(|m| format!(", limits.memory={m}"))
                        .unwrap_or_default();
                    let last_state_part = if oom.from_last_state {
                        ", observed in lastState.terminated"
                    } else {
                        ""
                    };
                    let orig = e.message().trim();
                    return Err(ExecuteRpcError {
                        err: RunnerError::Remote(format!(
                            "pool_b worker '{sandbox_name}': Pool B Kata worker OOMKilled while running step '{}' (container '{}'{}{}{}; raise kataPool.resources.limits.memory and ensure RuntimeClass.overhead.podFixed.memory >= 512Mi-1Gi under sandbox_cgroup_only=true; original transport error: {orig})",
                            step.id, oom.container, exit_part, limit_part, last_state_part
                        )),
                        fatal_pod_loss: true,
                    });
                }
                return Err(ExecuteRpcError {
                    fatal_pod_loss: fatal,
                    err: format_remote_step_rpc_error(
                        "pool_b",
                        sandbox_name,
                        &step.id,
                        step.resources.timeout_ms,
                        execute_timeout,
                        &e,
                    ),
                });
            }
        };

        write_back_outputs(
            workspace_root,
            step,
            resp.exit_code,
            &resp.output_files,
            &resp.output_blobs,
        )
        .map_err(|err| ExecuteRpcError {
            err,
            fatal_pod_loss: false,
        })?;

        let worker_label = if resp.worker_id.is_empty() {
            sandbox_name.to_string()
        } else {
            resp.worker_id
        };

        let compile_cache_seed_outcome = (!resp.compile_cache_seed_outcome.is_empty())
            .then_some(resp.compile_cache_seed_outcome);
        if let Some(ref outcome) = compile_cache_seed_outcome {
            self.record_compile_cache_seed(outcome, resp.compile_cache_seed_ms);
        }
        let seed_hydration_outcome =
            (!resp.seed_hydration_outcome.is_empty()).then_some(resp.seed_hydration_outcome);

        Ok(StepExecutionOutput {
            exit_code: resp.exit_code,
            stdout: resp.stdout,
            stderr: resp.stderr,
            duration_ms: resp.duration_ms,
            vm_boot_ms,
            runner_backend: self.backend_name().to_string(),
            worker_id: Some(worker_label),
            l1_cache_hits: resp.l1_cache_hits,
            blobs_fetched: resp.blobs_fetched,
            compile_cache_seed_outcome,
            compile_cache_seed_ms: resp.compile_cache_seed_ms,
            compiler_cache_hits: resp.compiler_cache_hits,
            compiler_cache_misses: resp.compiler_cache_misses,
            seed_hydration_outcome,
            seed_hydration_ms: resp.seed_hydration_ms,
            // Pool B sandboxes are strictly untrusted: never accept mutant cache writes.
            mutant_cache_updates: Vec::new(),
        })
    }
}
