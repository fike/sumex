// SPDX-License-Identifier: Apache-2.0

use super::*;

impl SumexEngine {
    pub(in crate::engine) async fn finalize_terminal_run(
        &self,
        input: TerminalRunInput<'_>,
    ) -> Result<RunResult> {
        self.finalize_terminal_run_with_signing(input, false, false)
            .await
    }

    pub(in crate::engine) async fn finalize_terminal_run_with_signing(
        &self,
        input: TerminalRunInput<'_>,
        allow_provenance_signing: bool,
        force_high_risk_isolation: bool,
    ) -> Result<RunResult> {
        let TerminalRunInput {
            run_id,
            sub,
            tx,
            observer,
            virtual_tree_hash,
            final_state,
            patch_to_feedback_ms,
            policy_eval,
            steps,
            diagnostics,
            eval_verdicts,
            dag,
            pipeline_sha256,
            head_sha,
            best_effort,
        } = input;
        let prov_res = self
            .emit_provenance_and_audit(ProvenanceAuditInput {
                run_id,
                sub,
                virtual_tree_hash,
                run_state: final_state,
                policy_eval: &policy_eval,
                steps: &steps,
                dag,
                pipeline_sha256,
                head_sha,
                allow_provenance_signing,
                force_high_risk_isolation,
            })
            .await;
        let (provenance_cas_hash, provenance_bundle_cas_hash) =
            apply_best_effort(best_effort, prov_res)?.unwrap_or_default();
        let result = RunResult {
            run_id: run_id.to_string(),
            repo_id: sub.repo_id.clone(),
            base_commit: sub.base_commit.clone(),
            virtual_tree_hash: virtual_tree_hash.to_string(),
            state: final_state.to_string(),
            patch_to_feedback_ms,
            policy: policy_eval,
            steps,
            diagnostics,
            eval_verdicts,
            provenance_cas_hash: provenance_cas_hash.clone(),
            provenance_bundle_cas_hash,
        };
        let persist_res = self.record_and_persist_run(&result, &sub.actor, dag).await;
        let _ = apply_best_effort(best_effort, persist_res)?;
        emit_run_event(tx, observer, run_result_to_completed_event(&result));
        if matches!(final_state, "PASSED" | "FAILED") {
            info!(
                run_id = %result.run_id,
                state = %result.state,
                patch_to_feedback_ms = result.patch_to_feedback_ms,
                provenance = %result.provenance_cas_hash,
                "completed speculative patch run"
            );
        }
        Ok(result)
    }

    pub(in crate::engine) async fn emit_provenance_and_audit(
        &self,
        input: ProvenanceAuditInput<'_>,
    ) -> Result<(String, Option<String>)> {
        let ProvenanceAuditInput {
            run_id,
            sub,
            virtual_tree_hash,
            run_state,
            policy_eval,
            steps,
            dag,
            pipeline_sha256,
            head_sha,
            allow_provenance_signing,
            force_high_risk_isolation,
        } = input;
        let resolved_git_commit = head_sha.filter(|s| is_immutable_git_commit(s));
        let now = unix_now_ms();
        let step_hashes: Vec<(String, String)> = steps
            .iter()
            .map(|s| (s.step_id.clone(), s.raw_log_cas_hash.clone()))
            .collect();
        let declared_outputs: Vec<SlsaArtifactDigest> = steps
            .iter()
            .flat_map(|s| s.output_digests.iter().cloned())
            .collect();
        let policy_summary = SlsaPolicySummary::from_evaluation(policy_eval);
        let effective_stages = collect_effective_run_stages(&sub.stages, steps, dag);
        let stage_labels: Vec<String> = effective_stages
            .iter()
            .map(|s| s.as_str().to_string())
            .collect();
        let slsa_input = SlsaProvenanceInput {
            run_id,
            repo_id: &sub.repo_id,
            base_commit: &sub.base_commit,
            virtual_tree_hash,
            runner_backend: self.runner.backend_name(),
            actor: &sub.actor,
            step_log_hashes: &step_hashes,
            finished_on_unix_ms: now,
            git_commit: resolved_git_commit,
            declared_outputs: &declared_outputs,
            pipeline_sha256,
            policy_summary: Some(&policy_summary),
            stages: &stage_labels,
        };
        let signing_authorized = is_provenance_signing_authorized(
            allow_provenance_signing,
            force_high_risk_isolation,
            sub.preapplied_diff,
            sub.extra_files.is_empty(),
            &policy_eval.decision,
            resolved_git_commit,
        );
        let will_sign = signing_authorized
            && crate::provenance::should_sign_run(
                &self.provenance_signing,
                &effective_stages,
                run_state,
            );
        let slsa = build_slsa_statement_for_run(
            &slsa_input,
            strict_slsa_required(self.provenance_signing.fail_closed, will_sign),
        )
        .map_err(|err| anyhow::anyhow!("{}", self.redact_str(&format!("{err:#}"))))?;
        let slsa_bytes = serde_json::to_vec(&slsa)?;
        let provenance_cas_hash = self.cas.put_blob(&slsa_bytes).await?;

        let provenance_bundle_cas_hash = if will_sign {
            match crate::provenance::sign_slsa_statement_with_cosign(
                &self.provenance_signing,
                &slsa_bytes,
            )
            .await
            {
                Ok(outcome) => {
                    let bundle_hash = self.cas.put_blob(&outcome.bundle_bytes).await?;
                    info!(
                        run_id = %run_id,
                        used_tsa_failover = outcome.used_tsa_failover,
                        bundle = %bundle_hash,
                        "signed SLSA v1.0 provenance statement"
                    );
                    Some(bundle_hash)
                }
                Err(err) if self.provenance_signing.fail_closed => {
                    let redacted = self.redact_str(&format!("{err:#}"));
                    let _ = self
                        .append_audit_record(AuditRecord {
                            timestamp_unix_ms: now,
                            actor: sub.actor.clone(),
                            run_id: run_id.to_string(),
                            repo_id: sub.repo_id.clone(),
                            base_commit: sub.base_commit.clone(),
                            virtual_tree_hash: virtual_tree_hash.to_string(),
                            run_state: "PROVENANCE_SIGNING_FAILED".to_string(),
                            policy_decision: format!("{:?}", policy_eval.decision).to_uppercase(),
                            risk_level: format!("{:?}", policy_eval.risk_level).to_uppercase(),
                            provenance_cas_hash: provenance_cas_hash.clone(),
                        })
                        .await;
                    return Err(anyhow::anyhow!(
                        "provenance signing failed in fail-closed mode: {redacted}"
                    ));
                }
                Err(err) => {
                    let redacted = self.redact_str(&format!("{err:#}"));
                    warn!(
                        run_id = %run_id,
                        error = %redacted,
                        "provenance signing failed (fail-open); keeping unsigned SLSA statement"
                    );
                    None
                }
            }
        } else {
            None
        };

        self.append_audit_record(AuditRecord {
            timestamp_unix_ms: now,
            actor: sub.actor.clone(),
            run_id: run_id.to_string(),
            repo_id: sub.repo_id.clone(),
            base_commit: sub.base_commit.clone(),
            virtual_tree_hash: virtual_tree_hash.to_string(),
            run_state: run_state.to_string(),
            policy_decision: format!("{:?}", policy_eval.decision).to_uppercase(),
            risk_level: format!("{:?}", policy_eval.risk_level).to_uppercase(),
            provenance_cas_hash: provenance_cas_hash.clone(),
        })
        .await?;

        Ok((provenance_cas_hash, provenance_bundle_cas_hash))
    }

    pub(in crate::engine) async fn record_and_persist_run(
        &self,
        result: &RunResult,
        actor: &AuditActor,
        dag: Option<&sumex_core::DagSpec>,
    ) -> Result<()> {
        let mut cache_hits_exact = 0u64;
        let mut cache_hits_ast = 0u64;
        let mut cache_misses = 0u64;
        let mut compute_vcpu_ms = 0u64;

        for step in &result.steps {
            match step.cache_hit.as_str() {
                "EXACT_CAS" => {
                    cache_hits_exact += 1;
                }
                "AST_EARLY_CUTOFF" => {
                    cache_hits_ast += 1;
                }
                _ => {
                    cache_misses += 1;
                    let vcpus = dag
                        .and_then(|d| d.step_by_id(&step.step_id))
                        .map(|spec| u64::from(spec.resources.vcpus.max(1)))
                        .unwrap_or(1);
                    compute_vcpu_ms = compute_vcpu_ms
                        .saturating_add(step.duration_ms.max(1).saturating_mul(vcpus));
                }
            }
        }

        let tokens_saved: u64 = result
            .diagnostics
            .iter()
            .map(|d| d.compression.estimated_tokens_saved as u64)
            .sum();

        self.patch_to_feedback_hist
            .record(result.patch_to_feedback_ms as f64, &[]);
        let steps_executed = (result.steps.len() as u64).max(
            cache_hits_exact
                .saturating_add(cache_hits_ast)
                .saturating_add(cache_misses),
        );
        self.metrics.record_run(&crate::metrics::RunMetricsRecord {
            state: &result.state,
            patch_to_feedback_ms: result.patch_to_feedback_ms,
            tokens_saved,
            compute_vcpu_ms,
            exact_hits: cache_hits_exact,
            ast_hits: cache_hits_ast,
            misses: cache_misses,
            steps_executed,
        });
        for diag in &result.diagnostics {
            self.metrics
                .record_compression_ratio(diag.compression.compression_ratio);
        }

        let session_id = actor
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let model_name = actor
            .model_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mut stored = StoredRun {
            run_id: result.run_id.clone(),
            repo_id: result.repo_id.clone(),
            base_commit: result.base_commit.clone(),
            virtual_tree_hash: result.virtual_tree_hash.clone(),
            state: result.state.clone(),
            patch_to_feedback_ms: result.patch_to_feedback_ms,
            policy_json: serde_json::to_string(&result.policy)?,
            steps_json: serde_json::to_string(&result.steps)?,
            diagnostics_json: serde_json::to_string(&result.diagnostics)?,
            provenance_cas_hash: result.provenance_cas_hash.clone(),
            provenance_bundle_cas_hash: result
                .provenance_bundle_cas_hash
                .clone()
                .unwrap_or_default(),
            actor_json: serde_json::to_string(actor)?,
            actor_id: actor.identity.clone(),
            actor_kind: actor.kind.clone(),
            model_name,
            session_id: session_id.clone(),
            attempt_number: 0,
            tokens_saved,
            compute_vcpu_ms,
            cache_hits_exact,
            cache_hits_ast,
            cache_misses,
            eval_verdicts_json: serde_json::to_string(&result.eval_verdicts)?,
        };

        if let Some(ref sid) = session_id {
            let now_ms = unix_now_ms();
            let attempt_number = self.cas.upsert_run_with_attempt(&stored).await?;
            self.invalidate_metrics_finops_cache().await;
            stored.attempt_number = attempt_number;
            let mut map = self.session_attempts.lock().await;
            if result.state == "PASSED" {
                self.convergence_loops_hist
                    .record(attempt_number as f64, &[]);
                self.metrics.record_convergence_loops(attempt_number);
                map.remove_and_prune(sid, now_ms, SESSION_ATTEMPTS_TTL_MS);
            } else {
                map.insert_bounded(
                    sid,
                    attempt_number,
                    now_ms,
                    MAX_SESSION_ATTEMPTS_CACHE,
                    SESSION_ATTEMPTS_TTL_MS,
                );
            }
            Ok(())
        } else {
            self.cas.upsert_run(&stored).await?;
            self.invalidate_metrics_finops_cache().await;
            Ok(())
        }
    }
}
