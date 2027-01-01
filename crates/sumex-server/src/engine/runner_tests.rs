// SPDX-License-Identifier: Apache-2.0

use super::*;
use sumex_core::{QueuedPatch, SpeculativeMergeQueue};

fn dummy_patch(id: &str, repo: &str, base: &str) -> QueuedPatch {
    QueuedPatch {
        patch_id: id.to_string(),
        repo_id: repo.to_string(),
        base_commit: base.to_string(),
        unified_diff: String::new(),
        extra_files: vec![],
        touched_paths: vec![],
        status: sumex_core::QueueItemStatus::Pending,
    }
}

#[test]
fn issue_67_runner_helper_predicates_and_policy_gates() {
    let mut mq = SpeculativeMergeQueue::new();
    assert!(!queue_contains_patch(&mq, "P1"));
    let lane = ("org/repo".to_string(), "base1".to_string());
    assert!(!lane_has_pending_entries(&mq, &lane));
    mq.enqueue(dummy_patch("P1", "org/other", "base1"));
    assert!(!queue_contains_patch(&mq, "P2"));
    assert!(queue_contains_patch(&mq, "P1"));
    assert!(!lane_has_pending_entries(&mq, &lane));
    mq.enqueue(dummy_patch("P2", "org/repo", "base2"));
    assert!(!lane_has_pending_entries(&mq, &lane));
    mq.enqueue(dummy_patch("P3", "org/repo", "base1"));
    assert!(lane_has_pending_entries(&mq, &lane));

    assert!(!exceeded_respec_retries(0));
    assert!(!exceeded_respec_retries(MAX_SPECULATION_RETRIES - 1));
    assert!(exceeded_respec_retries(MAX_SPECULATION_RETRIES));
    assert!(exceeded_respec_retries(MAX_SPECULATION_RETRIES + 1));

    assert!(!should_wait_after_stack_conflict(0));
    assert!(!should_wait_after_stack_conflict(1));
    assert!(should_wait_after_stack_conflict(2));

    let mk_eval = |risk: sumex_policy::RiskLevel, decision: PolicyDecision| PolicyEvaluation {
        risk_level: risk,
        decision,
        violations: vec![],
        blast_radius_score: 0.0,
        blast_radius_contributors: vec![],
    };
    let floored = preserve_individual_policy_floor(
        mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
        &mk_eval(
            sumex_policy::RiskLevel::Medium,
            PolicyDecision::HumanReviewRequired,
        ),
        true,
    );
    assert_eq!(floored.risk_level, sumex_policy::RiskLevel::High);
    assert_eq!(floored.decision, PolicyDecision::HumanReviewRequired);

    let keep_auto = preserve_individual_policy_floor(
        mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
        &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
        false,
    );
    assert_eq!(keep_auto.risk_level, sumex_policy::RiskLevel::Low);
    assert_eq!(keep_auto.decision, PolicyDecision::AutoMerge);

    let keep_block = preserve_individual_policy_floor(
        mk_eval(sumex_policy::RiskLevel::High, PolicyDecision::Block),
        &mk_eval(
            sumex_policy::RiskLevel::Medium,
            PolicyDecision::HumanReviewRequired,
        ),
        false,
    );
    assert_eq!(keep_block.decision, PolicyDecision::Block);

    assert!(should_retry_after_wave_error(true, true, false));
    assert!(!should_retry_after_wave_error(false, true, false));
    assert!(!should_retry_after_wave_error(true, false, false));
    assert!(!should_retry_after_wave_error(true, true, true));

    assert_eq!(
        merge_gate_receipt(
            &mk_eval(sumex_policy::RiskLevel::High, PolicyDecision::Block),
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            false,
        )
        .unwrap()
        .status,
        MergeExecutionStatus::Blocked
    );
    assert_eq!(
        merge_gate_receipt(
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            &mk_eval(sumex_policy::RiskLevel::High, PolicyDecision::Block),
            false,
        )
        .unwrap()
        .status,
        MergeExecutionStatus::Blocked
    );
    assert_eq!(
        merge_gate_receipt(
            &mk_eval(
                sumex_policy::RiskLevel::Medium,
                PolicyDecision::HumanReviewRequired
            ),
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            false,
        )
        .unwrap()
        .status,
        MergeExecutionStatus::HeldForReview
    );
    assert_eq!(
        merge_gate_receipt(
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            &mk_eval(
                sumex_policy::RiskLevel::Medium,
                PolicyDecision::HumanReviewRequired
            ),
            false,
        )
        .unwrap()
        .status,
        MergeExecutionStatus::HeldForReview
    );
    assert_eq!(
        merge_gate_receipt(
            &mk_eval(sumex_policy::RiskLevel::High, PolicyDecision::AutoMerge),
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            false,
        )
        .unwrap()
        .status,
        MergeExecutionStatus::HeldForReview
    );
    assert_eq!(
        merge_gate_receipt(
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            &mk_eval(sumex_policy::RiskLevel::High, PolicyDecision::AutoMerge),
            false,
        )
        .unwrap()
        .status,
        MergeExecutionStatus::HeldForReview
    );
    assert_eq!(
        merge_gate_receipt(
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            true,
        )
        .unwrap()
        .status,
        MergeExecutionStatus::HeldForReview
    );
    assert!(
        merge_gate_receipt(
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
            false,
        )
        .is_none()
    );

    assert!(path_touches_sumex_dir(".sumex"));
    assert!(path_touches_sumex_dir(".SUMEX/pipeline.ts"));
    assert!(path_touches_sumex_dir("./.sumex/config.toml"));
    assert!(!path_touches_sumex_dir("src/sumex.rs"));
    assert!(!path_touches_sumex_dir(".sumex2/pipeline.ts"));

    assert!(should_bypass_speculative_queue(false, false, &[]));
    assert!(should_bypass_speculative_queue(true, true, &[]));
    assert!(should_bypass_speculative_queue(
        true,
        false,
        &[".sumex/pipeline.ts".to_string()]
    ));
    assert!(!should_bypass_speculative_queue(
        true,
        false,
        &["src/lib.rs".to_string()]
    ));
    let floored_untrusted = preserve_individual_policy_floor(
        mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
        &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
        true,
    );
    assert_eq!(floored_untrusted.risk_level, sumex_policy::RiskLevel::High);
    assert_eq!(
        floored_untrusted.decision,
        PolicyDecision::HumanReviewRequired
    );
    let keep_block_untrusted = preserve_individual_policy_floor(
        mk_eval(sumex_policy::RiskLevel::High, PolicyDecision::Block),
        &mk_eval(sumex_policy::RiskLevel::Low, PolicyDecision::AutoMerge),
        true,
    );
    assert_eq!(keep_block_untrusted.decision, PolicyDecision::Block);

    let mk_promoted = |force: bool, ts: Option<&str>| PromotedLayer {
        patch_id: "L".into(),
        unified_diff: String::new(),
        extra_files: vec![],
        apply_unified_diff: false,
        is_agent: false,
        force_high_risk_isolation: force,
        trusted_pipeline_ts: ts.map(ToOwned::to_owned),
        touched_paths: vec![],
        policy_files: vec![],
    };
    let base_opts = TrustedExecutionOptions::default();
    let clean_stack =
        resolve_stack_trust_options(&base_opts, &[mk_promoted(false, None)], &[(false, None)]);
    assert!(!clean_stack.force_high_risk_isolation);
    assert_eq!(clean_stack.trusted_pipeline_ts, None);

    let from_base = resolve_stack_trust_options(
        &TrustedExecutionOptions {
            force_high_risk_isolation: true,
            trusted_pipeline_ts: Some("base-ts".into()),
            ..Default::default()
        },
        &[mk_promoted(false, Some("promoted-ts"))],
        &[(false, Some("active-ts"))],
    );
    assert!(from_base.force_high_risk_isolation);
    assert_eq!(from_base.trusted_pipeline_ts.as_deref(), Some("base-ts"));

    let from_promoted = resolve_stack_trust_options(
        &base_opts,
        &[mk_promoted(true, Some("promoted-ts"))],
        &[(false, Some("active-ts"))],
    );
    assert!(from_promoted.force_high_risk_isolation);
    assert_eq!(
        from_promoted.trusted_pipeline_ts.as_deref(),
        Some("promoted-ts")
    );

    let from_active = resolve_stack_trust_options(
        &base_opts,
        &[mk_promoted(false, None)],
        &[(true, Some("active-ts"))],
    );
    assert!(from_active.force_high_risk_isolation);
    assert_eq!(
        from_active.trusted_pipeline_ts.as_deref(),
        Some("active-ts")
    );
}

#[tokio::test]
async fn issue_352_lane_promotion_guard_and_execute_promoted_merges_force_review() {
    let mq = std::sync::Mutex::new(SpeculativeMergeQueue::new());
    let coord = Arc::new(crate::engine::merge_queue_exec::SpeculativeQueueCoordinator::new());
    let notify = Arc::clone(&coord.notify);
    let lane = ("org/repo".to_string(), "base1".to_string());

    // 1. Dropping without finish_locked releases barrier and notifies waiters.
    {
        mq.lock().unwrap().begin_lane_promotion(&lane.0, &lane.1);
        let woken = notify.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        let guard =
            LanePromotionGuard::new(&mq, Arc::clone(&coord), lane.clone(), "P1".into(), vec![]);
        assert!(mq.lock().unwrap().is_lane_promoting(&lane.0, &lane.1));
        drop(guard);
        assert!(!mq.lock().unwrap().is_lane_promoting(&lane.0, &lane.1));
        tokio::time::timeout(std::time::Duration::from_secs(1), woken)
            .await
            .expect("LanePromotionGuard::drop must notify waiters");
    }

    // 2. finish_locked releases exactly once (both single and nested) and prevents double-decrement on drop.
    // Always drop `lock` before asserting so a mutated no-op `finish_locked` cannot self-deadlock on unwind.
    {
        let mut guard =
            LanePromotionGuard::new(&mq, Arc::clone(&coord), lane.clone(), "P1".into(), vec![]);
        let promoting_after_finish = {
            let mut lock = mq.lock().unwrap();
            lock.begin_lane_promotion(&lane.0, &lane.1);
            guard.finish_locked(&mut lock);
            lock.is_lane_promoting(&lane.0, &lane.1)
        };
        assert!(!promoting_after_finish);
        drop(guard);
        assert!(!mq.lock().unwrap().is_lane_promoting(&lane.0, &lane.1));
    }
    {
        let mut guard =
            LanePromotionGuard::new(&mq, Arc::clone(&coord), lane.clone(), "P1".into(), vec![]);
        let promoting_after_finish = {
            let mut lock = mq.lock().unwrap();
            lock.begin_lane_promotion(&lane.0, &lane.1);
            lock.begin_lane_promotion(&lane.0, &lane.1);
            guard.finish_locked(&mut lock);
            lock.is_lane_promoting(&lane.0, &lane.1)
        };
        assert!(promoting_after_finish);
        drop(guard);
        assert!(
            mq.lock().unwrap().is_lane_promoting(&lane.0, &lane.1),
            "finished guard must not decrement a second time on drop"
        );
        mq.lock().unwrap().end_lane_promotion(&lane.0, &lane.1);
        assert!(!mq.lock().unwrap().is_lane_promoting(&lane.0, &lane.1));
    }

    // 3. promoted_waiter_outcome distinguishes Failed, Blocked, missing outcome under auto-merge, and non-blocking statuses.
    let (s_fail, e_fail) = promoted_waiter_outcome(
        "P2",
        Some(MergeExecutionStatus::Failed),
        AutoMergeMode::GitFastForward,
    );
    assert_eq!(s_fail, "FAILED");
    assert!(e_fail.unwrap().to_string().contains("P2"));
    let (s_blk, e_blk) = promoted_waiter_outcome(
        "P2",
        Some(MergeExecutionStatus::Blocked),
        AutoMergeMode::GitFastForward,
    );
    assert_eq!(s_blk, "BLOCKED_BY_POLICY");
    assert!(e_blk.is_none());
    for active_mode in [AutoMergeMode::GitFastForward, AutoMergeMode::GitHubApi] {
        let (s_miss, e_miss) = promoted_waiter_outcome("P2", None, active_mode);
        assert_eq!(s_miss, "FAILED");
        let msg = e_miss.unwrap().to_string();
        assert!(msg.contains("missing") && msg.contains("P2"), "msg={msg}");
    }
    for ok_status in [
        Some(MergeExecutionStatus::HeldForReview),
        Some(MergeExecutionStatus::Merged),
        Some(MergeExecutionStatus::Disabled),
        None,
    ] {
        let (st, err) = promoted_waiter_outcome("P2", ok_status, AutoMergeMode::Disabled);
        assert_eq!(st, "PASSED");
        assert!(err.is_none());
    }

    // 4. execute_promoted_merges holds auto-merge when any MergeEntryMeta has force_high_risk_isolation.
    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = sumex_policy::AuditLog::open(&audit_path).unwrap();
    let eng = SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        sumex_policy::SecretVault::new(),
    );
    let low_auto = PolicyEvaluation {
        risk_level: sumex_policy::RiskLevel::Low,
        decision: PolicyDecision::AutoMerge,
        violations: vec![],
        blast_radius_score: 0.01,
        blast_radius_contributors: vec![],
    };
    let mk_meta = |force: bool| MergeEntryMeta {
        lane_key: lane.clone(),
        apply_unified_diff: false,
        is_agent: false,
        force_high_risk_isolation: force,
        trusted_pipeline_ts: None,
        base_repo: None,
        touched_paths: vec!["a.txt".into()],
        policy_files: vec![],
        individual_policy: low_auto.clone(),
        pr_number: None,
        head_sha: None,
        epoch_cancel_tx: None,
    };
    let promoted = vec![
        (dummy_patch("U1", &lane.0, &lane.1), mk_meta(true)),
        (dummy_patch("T2", &lane.0, &lane.1), mk_meta(false)),
    ];
    let actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };
    let (merged_layers, unmerged_ids, advanced_oid, outcomes) = eng
        .execute_promoted_merges(&lane, &promoted, "sha256:test", &actor)
        .await;
    assert!(merged_layers.is_empty());
    assert_eq!(unmerged_ids, vec!["U1", "T2"]);
    assert!(advanced_oid.is_none());
    assert_eq!(
        outcomes,
        vec![
            ("U1".to_string(), MergeExecutionStatus::HeldForReview),
            ("T2".to_string(), MergeExecutionStatus::HeldForReview),
        ]
    );
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit_text.contains("MERGE_HELD_FOR_REVIEW"));
    assert!(!audit_text.contains("AUTO_MERGED"));

    // 5. Untrusted fork PR with a hard-blocking violation must stay Block (never downgrade to HumanReviewRequired).
    let fake_tok = format!("ghp_{}", "x".repeat(36));
    let leak_diff = format!("+let tok = \"{fake_tok}\";\n");
    let blocked_eval = eng.evaluate_patch_with_options(
        false,
        &["src/lib.rs".to_string()],
        &leak_diff,
        &[],
        dir.path(),
        &TrustedExecutionOptions {
            force_high_risk_isolation: true,
            ..Default::default()
        },
    );
    assert_eq!(blocked_eval.decision, PolicyDecision::Block);
    assert_eq!(blocked_eval.risk_level, sumex_policy::RiskLevel::High);
    assert!(
        blocked_eval
            .violations
            .iter()
            .any(|v| v == "UNTRUSTED_PR_REQUIRES_REVIEW"),
        "violations={:?}",
        blocked_eval.violations
    );
}

#[tokio::test]
async fn issue_67_reject_cleanup_idempotency_and_finalize_best_effort() {
    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let eng = SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        Some(dir.path().to_path_buf()),
        None,
        audit,
        None,
        sumex_policy::SecretVault::new(),
    );

    let lane = ("org/repo".to_string(), "base1".to_string());
    eng.merge_queue
        .lock()
        .unwrap()
        .enqueue(dummy_patch("Q1", &lane.0, &lane.1));
    eng.merge_coordinator.register_entry(
        "Q1".into(),
        MergeEntryMeta {
            lane_key: lane.clone(),
            apply_unified_diff: false,
            is_agent: false,
            force_high_risk_isolation: false,
            trusted_pipeline_ts: None,
            base_repo: None,
            touched_paths: vec![],
            policy_files: vec![],
            individual_policy: eng.policy.evaluate_patch(false, &[], "", &[]),
            pr_number: None,
            head_sha: None,
            epoch_cancel_tx: None,
        },
    );
    let mut not_queued = false;
    eng.reject_and_cleanup_queue_entry("Q1", &lane, None, &mut not_queued);
    assert!(!not_queued);
    assert!(eng.merge_coordinator.entry_meta("Q1").is_some());
    assert_eq!(eng.merge_queue.lock().unwrap().snapshot().0.len(), 1);

    let mut queued = true;
    eng.reject_and_cleanup_queue_entry("Q1", &lane, None, &mut queued);
    assert!(!queued);
    assert!(eng.merge_coordinator.entry_meta("Q1").is_none());
    let (rem, _, rejected) = eng.merge_queue.lock().unwrap().snapshot();
    assert!(rem.is_empty());
    assert_eq!(rejected, vec!["Q1"]);

    // apply_best_effort swallows errors only when best_effort is true.
    assert_eq!(apply_best_effort(false, Ok(42)).unwrap(), Some(42));
    assert!(apply_best_effort::<i32>(false, Err(anyhow::anyhow!("boom"))).is_err());
    assert_eq!(apply_best_effort(true, Ok(42)).unwrap(), Some(42));
    assert_eq!(
        apply_best_effort::<i32>(true, Err(anyhow::anyhow!("boom"))).unwrap(),
        None
    );
}

#[test]
fn issue_273_compiler_cache_write_and_seed_hydration_policies_fail_closed() {
    let mut step = sumex_core::StepSpec {
        id: "test-unit".into(),
        name: None,
        stage: sumex_core::Stage::PrePr,
        command: vec!["cargo".into(), "test".into()],
        commands: vec![],
        workdir: ".".into(),
        depends_on: vec![],
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec![],
        env_allowlist: vec![],
        env: std::collections::BTreeMap::new(),
        cache_policy: sumex_core::CachePolicy::ReadWrite,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        flakiness: sumex_core::FlakinessConfig::default(),
        resources: sumex_core::ResourceLimits::default(),
        distiller: sumex_core::DistillerKind::Auto,
        isolation: sumex_core::IsolationTier::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };

    let eval_with = |risk_level, decision, violations: Vec<String>, contribs: Vec<String>| {
        sumex_policy::PolicyEvaluation {
            risk_level,
            decision,
            violations,
            blast_radius_score: 0.0,
            blast_radius_contributors: contribs,
        }
    };
    let low_allow = eval_with(
        sumex_policy::RiskLevel::Low,
        sumex_policy::PolicyDecision::Allow,
        vec![],
        vec![],
    );
    let low_auto = eval_with(
        sumex_policy::RiskLevel::Low,
        sumex_policy::PolicyDecision::AutoMerge,
        vec![],
        vec![],
    );
    let med_allow = eval_with(
        sumex_policy::RiskLevel::Medium,
        sumex_policy::PolicyDecision::Allow,
        vec![],
        vec![],
    );
    let high_allow = eval_with(
        sumex_policy::RiskLevel::High,
        sumex_policy::PolicyDecision::Allow,
        vec![],
        vec![],
    );
    let low_review = eval_with(
        sumex_policy::RiskLevel::Low,
        sumex_policy::PolicyDecision::HumanReviewRequired,
        vec![],
        vec![],
    );
    let low_supp = eval_with(
        sumex_policy::RiskLevel::Low,
        sumex_policy::PolicyDecision::Allow,
        vec!["LINT_OR_TEST_SUPPRESSION_ADDED".into()],
        vec![],
    );
    let low_sens = eval_with(
        sumex_policy::RiskLevel::Low,
        sumex_policy::PolicyDecision::Allow,
        vec![],
        vec!["auth/mod.rs (sensitive prefix 'auth/')".into()],
    );

    assert!(compute_allow_compiler_cache_write(false, &low_allow, &step));
    assert!(compute_allow_compiler_cache_write(false, &low_auto, &step));
    assert!(!compute_allow_compiler_cache_write(
        false, &med_allow, &step
    ));
    assert!(!compute_allow_compiler_cache_write(true, &low_allow, &step));
    assert!(!compute_allow_compiler_cache_write(
        false,
        &high_allow,
        &step
    ));
    assert!(!compute_allow_compiler_cache_write(
        false,
        &low_review,
        &step
    ));
    assert!(!compute_allow_compiler_cache_write(false, &low_supp, &step));
    assert!(!compute_allow_compiler_cache_write(false, &low_sens, &step));

    step.isolation = sumex_core::IsolationTier::EphemeralVm;
    assert!(!compute_allow_compiler_cache_write(
        false, &low_allow, &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &[sumex_core::Stage::PostMerge],
        &step
    ));

    step.isolation = sumex_core::IsolationTier::Auto;
    step.stage = sumex_core::Stage::Release;
    assert!(!compute_allow_compiler_cache_write(
        false, &low_allow, &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &[sumex_core::Stage::PostMerge],
        &step
    ));

    step.stage = sumex_core::Stage::PrePr;
    assert!(!compute_hydrate_cargo_target_seed(
        false,
        true,
        true,
        true,
        &[sumex_core::Stage::PostMerge],
        &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        false,
        true,
        true,
        &[sumex_core::Stage::PostMerge],
        &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        false,
        true,
        &[sumex_core::Stage::PostMerge],
        &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        false,
        &[sumex_core::Stage::PostMerge],
        &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &[sumex_core::Stage::PrePr],
        &step
    ));
    assert!(compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &[sumex_core::Stage::PostMerge],
        &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &[sumex_core::Stage::PostMerge, sumex_core::Stage::Release],
        &step
    ));

    step.stage = sumex_core::Stage::PostMerge;
    assert!(compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &[],
        &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        false,
        true,
        true,
        &[],
        &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &[sumex_core::Stage::Release],
        &step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        false,
        true,
        true,
        true,
        &[],
        &step
    ));

    let reg = crate::metrics::MetricsRegistry::new();
    let mk_out = |hits: u64, misses: u64, outcome: Option<&str>, ms: u64| {
        sumex_runner::StepExecutionOutput {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            duration_ms: 1,
            vm_boot_ms: 0,
            runner_backend: "mock".into(),
            worker_id: None,
            l1_cache_hits: 0,
            blobs_fetched: 0,
            compile_cache_seed_outcome: None,
            compile_cache_seed_ms: 0,
            compiler_cache_hits: hits,
            compiler_cache_misses: misses,
            seed_hydration_outcome: outcome.map(String::from),
            seed_hydration_ms: ms,
            mutant_cache_updates: Vec::new(),
        }
    };
    record_step_cache_telemetry(&reg, &mk_out(0, 0, None, 0));
    record_step_cache_telemetry(&reg, &mk_out(0, 0, Some(""), 15));
    record_step_cache_telemetry(&reg, &mk_out(4, 1, Some("published"), 33));
    let prom = reg.render_prometheus(&sumex_core::FinOpsSummary::default());
    assert!(prom.contains("sumex_compiler_cache_hits_total 4"));
    assert!(prom.contains("sumex_compiler_cache_misses_total 1"));
    assert!(prom.contains(r#"sumex_cargo_target_seed_hydration_total{outcome="published"} 1"#));
    assert!(prom.contains("sumex_cargo_target_seed_hydration_ms_count 1"));
    assert!(prom.contains("sumex_cargo_target_seed_hydration_ms_sum 33"));
}

#[test]
fn issue_294_and_300_warm_trunk_routing_never_downgrades_risk_level() {
    let mk_eval = |risk: sumex_policy::RiskLevel,
                   decision: PolicyDecision,
                   violations: Vec<&str>| PolicyEvaluation {
        risk_level: risk,
        decision,
        violations: violations.into_iter().map(String::from).collect(),
        blast_radius_score: 0.0,
        blast_radius_contributors: vec![],
    };
    let high_review = mk_eval(
        sumex_policy::RiskLevel::High,
        PolicyDecision::HumanReviewRequired,
        vec![],
    );
    let high_block = mk_eval(sumex_policy::RiskLevel::High, PolicyDecision::Block, vec![]);
    let med_review = mk_eval(
        sumex_policy::RiskLevel::Medium,
        PolicyDecision::HumanReviewRequired,
        vec![],
    );
    let low_auto = mk_eval(
        sumex_policy::RiskLevel::Low,
        PolicyDecision::AutoMerge,
        vec![],
    );

    // Non-blocked authoritative trunk push with preapplied diff and no extra_files enables warm routing only.
    assert!(compute_allow_warm_trunk_routing(
        &high_review,
        true,
        true,
        true,
        false
    ));
    // Flipping any guard disables warm trunk routing so PRs, blocks, extra_files, and untrusted forks stay on Pool B.
    assert!(!compute_allow_warm_trunk_routing(
        &high_review,
        false,
        true,
        true,
        false
    ));
    assert!(!compute_allow_warm_trunk_routing(
        &high_review,
        true,
        false,
        true,
        false
    ));
    assert!(!compute_allow_warm_trunk_routing(
        &high_review,
        true,
        true,
        false,
        false
    ));
    assert!(!compute_allow_warm_trunk_routing(
        &high_review,
        true,
        true,
        true,
        true
    ));
    assert!(!compute_allow_warm_trunk_routing(
        &high_block,
        true,
        true,
        true,
        false
    ));
    for violation in [
        "PIPELINE_MODIFIED",
        "PIPELINE_MODIFIED_BY_AGENT",
        "TEST_ASSERTIONS_REMOVED",
        "TEST_ASSERTIONS_REMOVED:foo",
        "BRANCH_DIFF_TRUNCATED_SPAN",
        "BRANCH_DIFF_TRUNCATED_NON_ANCESTOR",
        "BRANCH_DIFF_UNAVAILABLE",
    ] {
        let ev = mk_eval(
            sumex_policy::RiskLevel::High,
            PolicyDecision::HumanReviewRequired,
            vec![violation],
        );
        assert!(
            !compute_allow_warm_trunk_routing(&ev, true, true, true, false),
            "expected violation {violation} to disable warm trunk routing"
        );
    }
    assert!(compute_allow_warm_trunk_routing(
        &med_review,
        true,
        true,
        true,
        false
    ));
    assert!(compute_allow_warm_trunk_routing(
        &low_auto, true, true, true, false
    ));

    // HIGH risk is never downgraded to MEDIUM, so compiler cache write & seed hydration stay false for HIGH.
    let mut pages_step = sumex_core::StepSpec {
        id: "publish-gh-pages".into(),
        name: None,
        stage: sumex_core::Stage::PostMerge,
        command: vec!["true".into()],
        commands: vec![],
        env: Default::default(),
        workdir: ".".into(),
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec![],
        depends_on: vec![],
        cache_policy: sumex_core::CachePolicy::Disabled,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        flakiness: Default::default(),
        distiller: sumex_core::DistillerKind::Generic,
        resources: sumex_core::ResourceLimits::default(),
        isolation: sumex_core::IsolationTier::Warm,
        env_allowlist: vec![],
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    assert!(!compute_allow_compiler_cache_write(
        false,
        &high_review,
        &pages_step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        false,
        true,
        true,
        true,
        &[sumex_core::Stage::PrePr, sumex_core::Stage::PostMerge],
        &pages_step
    ));

    // Issue #403: MEDIUM review runs must not write shared compiler caches; clean LOW runs may.
    assert!(!compute_allow_compiler_cache_write(
        false,
        &med_review,
        &pages_step
    ));
    let allow_pages = compute_allow_compiler_cache_write(false, &low_auto, &pages_step);
    assert!(allow_pages);
    assert!(compute_hydrate_cargo_target_seed(
        allow_pages,
        true,
        true,
        true,
        &[sumex_core::Stage::PrePr, sumex_core::Stage::PostMerge],
        &pages_step
    ));

    pages_step.stage = sumex_core::Stage::Release;
    assert!(!compute_allow_compiler_cache_write(
        false,
        &low_auto,
        &pages_step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &[sumex_core::Stage::Release],
        &pages_step
    ));

    pages_step.stage = sumex_core::Stage::PostMerge;
    pages_step.isolation = sumex_core::IsolationTier::EphemeralVm;
    assert!(!compute_allow_compiler_cache_write(
        false,
        &low_auto,
        &pages_step
    ));
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &[sumex_core::Stage::PostMerge],
        &pages_step
    ));
}

#[tokio::test]
async fn issue_300_extra_policy_violations_force_high_risk_and_review() {
    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let opts = TrustedExecutionOptions {
        extra_policy_violations: vec![
            "BRANCH_DIFF_TRUNCATED_SPAN".into(),
            "BRANCH_DIFF_TRUNCATED_SPAN".into(),
        ],
        ..Default::default()
    };
    let eval = engine.evaluate_patch_with_options(false, &[], "", &[], dir.path(), &opts);
    assert_eq!(eval.risk_level, sumex_policy::RiskLevel::High);
    assert_eq!(eval.decision, PolicyDecision::HumanReviewRequired);
    assert_eq!(
        eval.violations
            .iter()
            .filter(|v| v.as_str() == "BRANCH_DIFF_TRUNCATED_SPAN")
            .count(),
        1
    );
    assert!(!compute_allow_warm_trunk_routing(
        &eval, true, true, true, false
    ));
}

#[test]
fn issue_302_compute_hydrate_skips_cargo_metadata_only_steps() {
    let mk = |command: Vec<&str>, commands: Vec<Vec<&str>>| sumex_core::StepSpec {
        id: "s".into(),
        name: None,
        stage: sumex_core::Stage::PrePr,
        command: command.into_iter().map(String::from).collect(),
        commands: commands
            .into_iter()
            .map(|c| c.into_iter().map(String::from).collect())
            .collect(),
        env: Default::default(),
        workdir: ".".into(),
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec![],
        depends_on: vec![],
        cache_policy: sumex_core::CachePolicy::Disabled,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        flakiness: Default::default(),
        distiller: sumex_core::DistillerKind::Generic,
        resources: sumex_core::ResourceLimits::default(),
        isolation: sumex_core::IsolationTier::Auto,
        env_allowlist: vec![],
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    let stages = [sumex_core::Stage::PrePr, sumex_core::Stage::PostMerge];
    for cmd in [
        vec!["cargo", "check"],
        vec!["cargo", "clippy"],
        vec!["cargo", "+nightly", "check"],
        vec!["env", "RUSTDOCFLAGS=-D warnings", "cargo", "doc"],
        vec!["/usr/bin/cargo", "fmt", "--check"],
        vec!["cargo", "metadata"],
        vec!["cargo", "deny", "check"],
        vec!["cargo", "audit"],
        vec!["cargo", "tree"],
    ] {
        assert!(
            !compute_hydrate_cargo_target_seed(
                true,
                true,
                true,
                true,
                &stages,
                &mk(cmd.clone(), vec![]),
            ),
            "metadata-only command must not hydrate seed: {cmd:?}"
        );
    }
    assert!(!compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &stages,
        &mk(
            vec![],
            vec![vec!["cargo", "check"], vec!["cargo", "clippy"]]
        ),
    ));
    for cmd in [
        vec!["cargo", "test"],
        vec!["cargo", "build"],
        vec!["true"],
        vec![],
    ] {
        assert!(
            compute_hydrate_cargo_target_seed(
                true,
                true,
                true,
                true,
                &stages,
                &mk(cmd.clone(), vec![]),
            ),
            "codegen or non-cargo command must be eligible for seed hydration: {cmd:?}"
        );
    }
    assert!(compute_hydrate_cargo_target_seed(
        true,
        true,
        true,
        true,
        &stages,
        &mk(vec![], vec![vec!["cargo", "check"], vec!["cargo", "test"]]),
    ));
}

#[test]
fn issue_299_mutant_tsv_codec_and_lpt_wave_ordering() {
    use std::collections::{BTreeMap, HashMap};
    let k1 = "a".repeat(64);
    let k2 = "b".repeat(64);
    let entries = vec![
        sumex_core::StoredMutantOutcome {
            mutant_key: k1.clone(),
            repo_id: "org/repo".into(),
            outcome: "caught".into(),
            package_name: "pkg\tone".into(),
            mutated_file: "src/a\nb.rs".into(),
            mutant_name: "replace x\r\nwith y".into(),
            duration_ms: 100,
        },
        sumex_core::StoredMutantOutcome {
            mutant_key: k2.clone(),
            repo_id: "org/repo".into(),
            outcome: "missed".into(),
            package_name: "pkg".into(),
            mutated_file: "src/b.rs".into(),
            mutant_name: "skip".into(),
            duration_ms: 100,
        },
        sumex_core::StoredMutantOutcome {
            mutant_key: "BAD".into(),
            repo_id: "org/repo".into(),
            outcome: "caught".into(),
            package_name: "pkg".into(),
            mutated_file: "src/b.rs".into(),
            mutant_name: "skip".into(),
            duration_ms: 100,
        },
    ];
    let encoded = encode_mutant_cache_seed(&entries, 1024);
    let text = std::str::from_utf8(&encoded).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("pkg one\tsrc/a b.rs\treplace x  with y"));
    // Exact boundary fits; smaller than single line yields empty output.
    assert_eq!(encode_mutant_cache_seed(&entries, encoded.len()), encoded);
    assert!(encode_mutant_cache_seed(&entries, 10).is_empty());

    let mixed = format!(
        "\n{k1}\tcaught\tpkg\tsrc/a.rs\tmut1\n{k1}\tunviable\tpkg\tsrc/a.rs\tmut1\n{k2}\tmissed\tpkg\tsrc/b.rs\tmut2\nBAD\tcaught\tpkg\tsrc/c.rs\tmut3\nshort\tline\n"
    );
    let decoded = decode_mutant_cache_updates(mixed.as_bytes(), "org/repo", 10);
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].mutant_key, k1);
    assert_eq!(decoded[0].outcome, "unviable");
    assert_eq!(decoded[0].repo_id, "org/repo");
    let dedup_cap = format!(
        "{k1}\tcaught\tpkg\tsrc/a.rs\tmut1\n{k1}\tunviable\tpkg\tsrc/a.rs\tmut1\n{k2}\tcaught\tpkg\tsrc/b.rs\tmut2\n"
    );
    let capped = decode_mutant_cache_updates(dedup_cap.as_bytes(), "org/repo", 1);
    assert_eq!(capped.len(), 1);
    assert_eq!(capped[0].mutant_key, k1);
    assert_eq!(capped[0].outcome, "unviable");
    assert!(decode_mutant_cache_updates(mixed.as_bytes(), "  ", 10).is_empty());
    assert!(decode_mutant_cache_updates(mixed.as_bytes(), "org/repo", 0).is_empty());

    let mk_step = |id: &str, timeout_ms: u64| sumex_core::StepSpec {
        id: id.into(),
        name: None,
        stage: sumex_core::Stage::PrePr,
        command: vec!["true".into()],
        commands: vec![],
        workdir: ".".into(),
        depends_on: vec![],
        inputs: vec!["**/*".into()],
        interface_inputs: vec![],
        outputs: vec![],
        env_allowlist: vec![],
        env: BTreeMap::new(),
        cache_policy: CachePolicy::Disabled,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        flakiness: sumex_core::FlakinessConfig::default(),
        resources: sumex_core::ResourceLimits {
            vcpus: 1,
            memory_mb: 128,
            timeout_ms,
        },
        distiller: sumex_core::DistillerKind::Auto,
        isolation: sumex_core::IsolationTier::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    let dag = sumex_core::DagSpec {
        schema_version: "1.0".into(),
        name: "lpt".into(),
        steps: vec![
            mk_step("alpha", 1_000),
            mk_step("beta", 5_000),
            mk_step("gamma", 2_000),
            mk_step("delta", 2_000),
        ],
        evals: vec![],
        schedule: None,
        concurrency_limits: BTreeMap::new(),
    };
    let mut history = HashMap::new();
    history.insert("alpha".into(), 9_000);
    history.insert("beta".into(), 500);
    let mut wave = vec![
        "beta".into(),
        "gamma".into(),
        "delta".into(),
        "alpha".into(),
    ];
    sort_wave_lpt(&mut wave, &dag, &history);
    assert_eq!(wave, vec!["alpha", "delta", "gamma", "beta"]);
}

#[tokio::test]
async fn issue_299_early_cancel_on_wave_failure_and_sound_post_wave_mutant_commit() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path()).await.unwrap();
    let repo_dir = tempfile::tempdir().unwrap();
    let k_new = "c".repeat(64);
    let tsv_line = format!("{k_new}\tcaught\tpkg\tsrc/lib.rs\tmut_c\n");

    // Case 1: Wave has `mut` (cancel_on_wave_failure=true, passes & emits TSV),
    // `unit` (fails fast), and `clippy` (cancel_on_wave_failure=false, completes cleanly).
    // `mut` must be cancelled early when `unit` fails, `clippy` must still finish, and
    // ZERO rows may be committed to mutant_cache.
    let mut_seen_seed = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let mut_cancelled_early = Arc::new(AtomicBool::new(false));
    struct ScriptedRunner {
        fail_unit: bool,
        emit_tsv: Vec<u8>,
        mut_delay_ms: u64,
        seen_seed: Arc<std::sync::Mutex<Vec<u8>>>,
        saw_drop: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }
    struct DropFlag(Arc<AtomicBool>, bool);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            if !self.1 {
                self.0.store(true, Ordering::SeqCst);
            }
        }
    }
    #[async_trait::async_trait]
    impl SandboxRunner for ScriptedRunner {
        fn backend_name(&self) -> &'static str {
            "scripted"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            step: &sumex_core::StepSpec,
            ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match step.id.as_str() {
                "unit" => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    Ok(sumex_runner::StepExecutionOutput {
                        exit_code: if self.fail_unit { 1 } else { 0 },
                        stdout: vec![],
                        stderr: if self.fail_unit {
                            b"unit failed".to_vec()
                        } else {
                            vec![]
                        },
                        duration_ms: 20,
                        vm_boot_ms: 0,
                        runner_backend: "scripted".into(),
                        worker_id: None,
                        l1_cache_hits: 0,
                        blobs_fetched: 0,
                        compile_cache_seed_outcome: None,
                        compile_cache_seed_ms: 0,
                        compiler_cache_hits: 0,
                        compiler_cache_misses: 0,
                        seed_hydration_outcome: None,
                        seed_hydration_ms: 0,
                        mutant_cache_updates: vec![],
                    })
                }
                "clippy" => {
                    assert!(
                        ctx.mutant_cache_seed.is_none(),
                        "non-seed step must not receive mutant_cache_seed"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                    Ok(sumex_runner::StepExecutionOutput {
                        exit_code: 0,
                        stdout: b"clippy ok".to_vec(),
                        stderr: vec![],
                        duration_ms: 80,
                        vm_boot_ms: 0,
                        runner_backend: "scripted".into(),
                        worker_id: None,
                        l1_cache_hits: 0,
                        blobs_fetched: 0,
                        compile_cache_seed_outcome: None,
                        compile_cache_seed_ms: 0,
                        compiler_cache_hits: 0,
                        compiler_cache_misses: 0,
                        seed_hydration_outcome: None,
                        seed_hydration_ms: 0,
                        mutant_cache_updates: vec![],
                    })
                }
                _ => {
                    if let Some(seed) = ctx.mutant_cache_seed.as_deref() {
                        *self.seen_seed.lock().unwrap() = seed.clone();
                    }
                    let mut guard = DropFlag(Arc::clone(&self.saw_drop), false);
                    tokio::time::sleep(std::time::Duration::from_millis(self.mut_delay_ms)).await;
                    guard.1 = true;
                    Ok(sumex_runner::StepExecutionOutput {
                        exit_code: 0,
                        stdout: b"mut ok".to_vec(),
                        stderr: vec![],
                        duration_ms: self.mut_delay_ms,
                        vm_boot_ms: 0,
                        runner_backend: "scripted".into(),
                        worker_id: None,
                        l1_cache_hits: 0,
                        blobs_fetched: 0,
                        compile_cache_seed_outcome: None,
                        compile_cache_seed_ms: 0,
                        compiler_cache_hits: 0,
                        compiler_cache_misses: 0,
                        seed_hydration_outcome: None,
                        seed_hydration_ms: 0,
                        mutant_cache_updates: self.emit_tsv.clone(),
                    })
                }
            }
        }
    }

    let pipeline_ts = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "wave-cancel-test",
                steps: [
                    step("unit", { command: ["true"], cache_policy: "disabled" }),
                    step("clippy", { command: ["true"], cache_policy: "disabled", env_allowlist: ["CARGO_TARGET_DIR"] }),
                    step("mut", {
                        command: ["true"],
                        cache_policy: "disabled",
                        cancel_on_wave_failure: true,
                        env_allowlist: ["SUMEX_MUTANT_CACHE_SEED", "SUMEX_MUTANT_CACHE_OUT"],
                    }),
                ],
            });
        "#;
    std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), pipeline_ts).unwrap();

    let make_sub = || PatchSubmission {
        repo_id: "acme/mut".into(),
        base_commit: "main".into(),
        unified_diff: String::new(),
        extra_files: vec![],
        target_steps: vec![],
        stages: vec![],
        preapplied_diff: true,
        speculative_queue: false,
        actor: sumex_policy::AuditActor {
            kind: "HUMAN".into(),
            identity: "dev".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        },
    };

    // Run A: unit fails fast while mut sleeps 5s -> mut cancelled early, clippy finishes, 0 cache writes.
    let engine_fail = SumexEngine::new(
        cas.clone(),
        Arc::new(ScriptedRunner {
            fail_unit: true,
            emit_tsv: tsv_line.as_bytes().to_vec(),
            mut_delay_ms: 5_000,
            seen_seed: Arc::clone(&mut_seen_seed),
            saw_drop: Arc::clone(&mut_cancelled_early),
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit-a.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let res_fail = engine_fail
        .execute_patch_with_options(
            make_sub(),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_fail.state, "FAILED");
    assert!(mut_cancelled_early.load(Ordering::SeqCst));
    assert_eq!(
        res_fail
            .steps
            .iter()
            .find(|s| s.step_id == "mut")
            .unwrap()
            .state,
        "CANCELLED"
    );
    assert_eq!(
        res_fail
            .steps
            .iter()
            .find(|s| s.step_id == "mut")
            .unwrap()
            .exit_code,
        -1
    );
    assert_eq!(
        res_fail
            .steps
            .iter()
            .find(|s| s.step_id == "clippy")
            .unwrap()
            .state,
        "PASSED"
    );
    assert!(
        cas.list_mutant_outcomes_for_repo("acme/mut", 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Run B (zero poisoning!): mut finishes BEFORE unit fails -> mut PASSED with TSV updates,
    // yet unit FAILED in the same wave, so 0 rows may be committed to mutant_cache!
    let mut_fast_fail_sibling = SumexEngine::new(
        cas.clone(),
        Arc::new(ScriptedRunner {
            fail_unit: true,
            emit_tsv: tsv_line.as_bytes().to_vec(),
            mut_delay_ms: 1,
            seen_seed: Arc::clone(&mut_seen_seed),
            saw_drop: Arc::new(AtomicBool::new(false)),
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit-b.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let res_poison = mut_fast_fail_sibling
        .execute_patch_with_options(
            make_sub(),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_poison.state, "FAILED");
    assert_eq!(
        res_poison
            .steps
            .iter()
            .find(|s| s.step_id == "mut")
            .unwrap()
            .state,
        "PASSED"
    );
    assert!(
        cas.list_mutant_outcomes_for_repo("acme/mut", 10)
            .await
            .unwrap()
            .is_empty(),
        "failed sibling in wave must block committing mutant_cache updates"
    );

    // Run C: whole wave passes (trusted) -> commits TSV updates into mutant_cache.
    let engine_ok = SumexEngine::new(
        cas.clone(),
        Arc::new(ScriptedRunner {
            fail_unit: false,
            emit_tsv: tsv_line.as_bytes().to_vec(),
            mut_delay_ms: 5,
            seen_seed: Arc::clone(&mut_seen_seed),
            saw_drop: Arc::new(AtomicBool::new(false)),
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit-c.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let res_ok = engine_ok
        .execute_patch_with_options(
            make_sub(),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_ok.state, "PASSED");
    let cached = cas
        .list_mutant_outcomes_for_repo("acme/mut", 10)
        .await
        .unwrap();
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].mutant_key, k_new);

    // Run D: high-risk Pool B isolation receives read-only seed (even when it is the sole allowlist entry) and writes 0 new rows.
    let k_untrusted = "d".repeat(64);
    let untrusted_tsv = format!("{k_untrusted}\tcaught\tpkg\tsrc/lib.rs\tmut_d\n");
    let ro_pipeline_ts = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "wave-ro-test",
                steps: [
                    step("mut", {
                        command: ["true"],
                        cache_policy: "disabled",
                        env_allowlist: ["SUMEX_MUTANT_CACHE_SEED"],
                    }),
                ],
            });
        "#;
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), ro_pipeline_ts).unwrap();
    let seen_ro = Arc::new(std::sync::Mutex::new(Vec::new()));
    let engine_ro = SumexEngine::new(
        cas.clone(),
        Arc::new(ScriptedRunner {
            fail_unit: false,
            emit_tsv: untrusted_tsv.into_bytes(),
            mut_delay_ms: 5,
            seen_seed: Arc::clone(&seen_ro),
            saw_drop: Arc::new(AtomicBool::new(false)),
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit-d.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let res_ro = engine_ro
        .execute_patch_with_options(
            make_sub(),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                force_high_risk_isolation: true,
                trusted_pipeline_ts: Some(ro_pipeline_ts.to_string()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_ro.state, "PASSED");
    assert!(
        String::from_utf8_lossy(&seen_ro.lock().unwrap()).contains(&k_new),
        "Pool B must still receive read-only mutant_cache seed"
    );
    let after_ro = cas
        .list_mutant_outcomes_for_repo("acme/mut", 10)
        .await
        .unwrap();
    assert_eq!(after_ro.len(), 1);
    assert!(!after_ro.iter().any(|e| e.mutant_key == k_untrusted));

    // Run E: flaky step that passes on retry must NOT commit mutant_cache updates.
    let k_flaky = "e".repeat(64);
    let flaky_tsv = format!("{k_flaky}\tcaught\tpkg\tsrc/lib.rs\tmut_e\n");
    let flaky_pipeline_ts = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "wave-flaky-test",
                steps: [
                    step("mut", {
                        command: ["true"],
                        cache_policy: "disabled",
                        flakiness: { retry_on_fail: true, max_retries: 1 },
                        env_allowlist: ["SUMEX_MUTANT_CACHE_SEED", "SUMEX_MUTANT_CACHE_OUT"],
                    }),
                ],
            });
        "#;
    std::fs::write(
        repo_dir.path().join(".sumex/pipeline.ts"),
        flaky_pipeline_ts,
    )
    .unwrap();
    struct FlakyMutRunner {
        calls: AtomicUsize,
        tsv: Vec<u8>,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for FlakyMutRunner {
        fn backend_name(&self) -> &'static str {
            "flaky"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
            _ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(sumex_runner::StepExecutionOutput {
                exit_code: if n == 0 { 1 } else { 0 },
                stdout: vec![],
                stderr: vec![],
                duration_ms: 5,
                vm_boot_ms: 0,
                runner_backend: "flaky".into(),
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                compile_cache_seed_outcome: None,
                compile_cache_seed_ms: 0,
                compiler_cache_hits: 0,
                compiler_cache_misses: 0,
                seed_hydration_outcome: None,
                seed_hydration_ms: 0,
                mutant_cache_updates: if n == 0 { vec![] } else { self.tsv.clone() },
            })
        }
    }
    let engine_flaky = SumexEngine::new(
        cas.clone(),
        Arc::new(FlakyMutRunner {
            calls: AtomicUsize::new(0),
            tsv: flaky_tsv.into_bytes(),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit-e.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let res_flaky = engine_flaky
        .execute_patch_with_options(
            make_sub(),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_flaky.state, "PASSED");
    assert!(res_flaky.steps[0].flaky_detected);
    let after_flaky = cas
        .list_mutant_outcomes_for_repo("acme/mut", 10)
        .await
        .unwrap();
    assert_eq!(after_flaky.len(), 1);
    assert!(!after_flaky.iter().any(|e| e.mutant_key == k_flaky));
}

#[tokio::test]
async fn issue_301_merge_cancel_receivers_honors_all_paths() {
    let (_reg_tx0, reg_rx0) = tokio::sync::watch::channel(false);
    let (merged0, h0) = merge_cancel_receivers(None, None, reg_rx0);
    assert!(!*merged0.borrow());
    assert!(h0.is_none());

    let (_ext_tx1, ext_rx1) = tokio::sync::watch::channel(true);
    let (_reg_tx1, reg_rx1) = tokio::sync::watch::channel(false);
    let (merged1, h1) = merge_cancel_receivers(Some(ext_rx1), None, reg_rx1);
    assert!(*merged1.borrow());
    assert!(h1.is_none());

    let (_ext_tx2, ext_rx2) = tokio::sync::watch::channel(false);
    let (_reg_tx2, reg_rx2) = tokio::sync::watch::channel(true);
    let (merged2, h2) = merge_cancel_receivers(Some(ext_rx2), None, reg_rx2);
    assert!(*merged2.borrow());
    assert!(h2.is_none());

    let (ext_tx3, ext_rx3) = tokio::sync::watch::channel(false);
    let (_reg_tx3, reg_rx3) = tokio::sync::watch::channel(false);
    let (mut merged3, h3) = merge_cancel_receivers(Some(ext_rx3), None, reg_rx3);
    assert!(!*merged3.borrow());
    assert!(h3.is_some());
    ext_tx3.send(true).unwrap();
    merged3.changed().await.unwrap();
    assert!(*merged3.borrow());
    if let Some(h) = h3 {
        let _ = h.await;
    }

    let (_ext_tx4, ext_rx4) = tokio::sync::watch::channel(false);
    let (reg_tx4, reg_rx4) = tokio::sync::watch::channel(false);
    let (mut merged4, h4) = merge_cancel_receivers(Some(ext_rx4), None, reg_rx4);
    assert!(!*merged4.borrow());
    assert!(h4.is_some());
    reg_tx4.send(true).unwrap();
    merged4.changed().await.unwrap();
    assert!(*merged4.borrow());
    if let Some(h) = h4 {
        let _ = h.await;
    }

    let (_shut_tx5, shut_rx5) = tokio::sync::watch::channel(true);
    let (_reg_tx5, reg_rx5) = tokio::sync::watch::channel(false);
    let (merged5, h5) = merge_cancel_receivers(None, Some(shut_rx5), reg_rx5);
    assert!(*merged5.borrow());
    assert!(h5.is_none());

    let (shut_tx6, shut_rx6) = tokio::sync::watch::channel(false);
    let (_reg_tx6, reg_rx6) = tokio::sync::watch::channel(false);
    let (mut merged6, h6) = merge_cancel_receivers(None, Some(shut_rx6), reg_rx6);
    assert!(!*merged6.borrow());
    assert!(h6.is_some());
    shut_tx6.send(true).unwrap();
    merged6.changed().await.unwrap();
    assert!(*merged6.borrow());
    if let Some(h) = h6 {
        let _ = h.await;
    }
}

fn issue_331_mk_output(
    exit_code: i32,
    stdout: &[u8],
    stderr: &[u8],
    duration_ms: u64,
    mutant_cache_updates: Vec<u8>,
) -> sumex_runner::StepExecutionOutput {
    sumex_runner::StepExecutionOutput {
        exit_code,
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
        duration_ms,
        vm_boot_ms: 0,
        runner_backend: "scripted_331".into(),
        worker_id: None,
        l1_cache_hits: 0,
        blobs_fetched: 0,
        compile_cache_seed_outcome: None,
        compile_cache_seed_ms: 0,
        compiler_cache_hits: 0,
        compiler_cache_misses: 0,
        seed_hydration_outcome: None,
        seed_hydration_ms: 0,
        mutant_cache_updates,
    }
}

fn issue_331_mk_sub(repo_id: &str) -> PatchSubmission {
    PatchSubmission {
        repo_id: repo_id.into(),
        base_commit: "main".into(),
        unified_diff: String::new(),
        extra_files: vec![],
        target_steps: vec![],
        stages: vec![],
        preapplied_diff: true,
        speculative_queue: false,
        actor: sumex_policy::AuditActor {
            kind: "HUMAN".into(),
            identity: "dev".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        },
    }
}

#[tokio::test]
async fn issue_331_ready_queue_starts_dependent_before_unrelated_slow_wave_step_finishes() {
    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let repo_dir = tempfile::tempdir().unwrap();
    let pipeline_ts = r#"
        import { definePipeline, step } from "@sumex/sdk";
        export default definePipeline({
            name: "ready-queue-early-dispatch",
            steps: [
                step("fast_check", { command: ["true"], cache_policy: "disabled" }),
                step("unit_after_check", {
                    depends_on: ["fast_check"],
                    command: ["true"],
                    cache_policy: "disabled",
                }),
                step("slow_install", { command: ["true"], cache_policy: "disabled" }),
            ],
        });
    "#;
    std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), pipeline_ts).unwrap();

    struct EarlyDispatchRunner {
        unit_started: Arc<tokio::sync::Notify>,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for EarlyDispatchRunner {
        fn backend_name(&self) -> &'static str {
            "scripted_331"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            step: &sumex_core::StepSpec,
            _ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            match step.id.as_str() {
                "fast_check" => Ok(issue_331_mk_output(0, b"check ok", b"", 5, vec![])),
                "unit_after_check" => {
                    self.unit_started.notify_one();
                    Ok(issue_331_mk_output(0, b"unit ok", b"", 5, vec![]))
                }
                "slow_install" => {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        self.unit_started.notified(),
                    )
                    .await
                    {
                        Ok(()) => Ok(issue_331_mk_output(0, b"install ok", b"", 10, vec![])),
                        Err(_) => Ok(issue_331_mk_output(
                            1,
                            b"",
                            b"blocked by global wave barrier",
                            2000,
                            vec![],
                        )),
                    }
                }
                other => unreachable!("unexpected step {other}"),
            }
        }
    }

    let engine = SumexEngine::new(
        cas,
        Arc::new(EarlyDispatchRunner {
            unit_started: Arc::new(tokio::sync::Notify::new()),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let res = engine
        .execute_patch_with_options(
            issue_331_mk_sub("acme/rq-early"),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res.state, "PASSED");
    assert_eq!(res.steps.len(), 3);
    assert!(res.steps.iter().all(|s| s.state == "PASSED"));
}

#[tokio::test]
async fn issue_331_ready_queue_cancels_in_flight_cancelable_steps_and_blocks_downstream_on_failure()
{
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let repo_dir = tempfile::tempdir().unwrap();
    let k_new = "d".repeat(64);
    let tsv_line = format!("{k_new}\tcaught\tpkg\tsrc/lib.rs\tmut_d\n");

    let pipeline_ts = r#"
        import { definePipeline, step } from "@sumex/sdk";
        export default definePipeline({
            name: "ready-queue-fail-cancel",
            steps: [
                step("fast_fail", { command: ["false"], cache_policy: "disabled" }),
                step("slow_cancelable", {
                    command: ["true"],
                    cache_policy: "disabled",
                    cancel_on_wave_failure: true,
                    env_allowlist: ["SUMEX_MUTANT_CACHE_SEED", "SUMEX_MUTANT_CACHE_OUT"],
                }),
                step("slow_non_cancelable", { command: ["true"], cache_policy: "disabled" }),
                step("downstream_after_ok", {
                    depends_on: ["slow_non_cancelable"],
                    command: ["true"],
                    cache_policy: "disabled",
                }),
            ],
        });
    "#;
    std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), pipeline_ts).unwrap();

    struct DropFlag(Arc<AtomicBool>, bool);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            if !self.1 {
                self.0.store(true, Ordering::SeqCst);
            }
        }
    }
    struct FailCancelRunner {
        saw_drop: Arc<AtomicBool>,
        downstream_calls: Arc<AtomicUsize>,
        emit_tsv: Vec<u8>,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for FailCancelRunner {
        fn backend_name(&self) -> &'static str {
            "scripted_331"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            step: &sumex_core::StepSpec,
            _ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            match step.id.as_str() {
                "fast_fail" => {
                    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                    Ok(issue_331_mk_output(1, b"", b"boom", 15, vec![]))
                }
                "slow_cancelable" => {
                    let mut guard = DropFlag(Arc::clone(&self.saw_drop), false);
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    guard.1 = true;
                    Ok(issue_331_mk_output(
                        0,
                        b"done",
                        b"",
                        5000,
                        self.emit_tsv.clone(),
                    ))
                }
                "slow_non_cancelable" => {
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    Ok(issue_331_mk_output(0, b"ok", b"", 60, vec![]))
                }
                "downstream_after_ok" => {
                    self.downstream_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(issue_331_mk_output(0, b"should not run", b"", 5, vec![]))
                }
                other => unreachable!("unexpected step {other}"),
            }
        }
    }

    let saw_drop = Arc::new(AtomicBool::new(false));
    let downstream_calls = Arc::new(AtomicUsize::new(0));
    let engine = SumexEngine::new(
        cas.clone(),
        Arc::new(FailCancelRunner {
            saw_drop: Arc::clone(&saw_drop),
            downstream_calls: Arc::clone(&downstream_calls),
            emit_tsv: tsv_line.into_bytes(),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let started = Instant::now();
    let res = engine
        .execute_patch_with_options(
            issue_331_mk_sub("acme/rq-cancel"),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(res.state, "FAILED");
    assert!(saw_drop.load(Ordering::SeqCst));
    assert_eq!(downstream_calls.load(Ordering::SeqCst), 0);
    assert!(!res.steps.iter().any(|s| s.step_id == "downstream_after_ok"));
    assert_eq!(
        res.steps
            .iter()
            .find(|s| s.step_id == "slow_cancelable")
            .unwrap()
            .state,
        "CANCELLED"
    );
    assert_eq!(
        res.steps
            .iter()
            .find(|s| s.step_id == "slow_non_cancelable")
            .unwrap()
            .state,
        "PASSED"
    );
    let cached = cas
        .list_mutant_outcomes_for_repo("acme/rq-cancel", 10)
        .await
        .unwrap();
    assert!(cached.is_empty());
}

#[tokio::test]
async fn issue_331_ready_queue_refreshes_outputs_and_cas_hits_while_sibling_runs() {
    use std::sync::atomic::AtomicUsize;

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let repo_dir = tempfile::tempdir().unwrap();
    let pipeline_ts = r#"
        import { definePipeline, step } from "@sumex/sdk";
        export default definePipeline({
            name: "ready-queue-outputs-cas",
            steps: [
                step("producer", {
                    inputs: ["seed.txt"],
                    outputs: ["artifact.txt"],
                    command: ["true"],
                    cache_policy: "read_write",
                }),
                step("consumer", {
                    depends_on: ["producer"],
                    inputs: ["artifact.txt"],
                    command: ["true"],
                    cache_policy: "disabled",
                }),
                step("slow_sibling", {
                    command: ["true"],
                    cache_policy: "disabled",
                }),
            ],
        });
    "#;
    std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), pipeline_ts).unwrap();
    std::fs::write(repo_dir.path().join("seed.txt"), "seed-v1").unwrap();

    struct OutputAndCasRunner {
        consumer_started: Arc<tokio::sync::Notify>,
        producer_calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for OutputAndCasRunner {
        fn backend_name(&self) -> &'static str {
            "scripted_331"
        }
        fn isolates_workspace(&self) -> bool {
            true
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            ws: &Path,
            step: &sumex_core::StepSpec,
            ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            match step.id.as_str() {
                "producer" => {
                    self.producer_calls.fetch_add(1, Ordering::SeqCst);
                    std::fs::write(ws.join("artifact.txt"), b"built-artifact").unwrap();
                    Ok(issue_331_mk_output(0, b"produced", b"", 5, vec![]))
                }
                "consumer" => {
                    assert!(
                        ctx.file_hashes.contains_key("artifact.txt"),
                        "consumer must see refreshed artifact.txt hash before slow_sibling finishes"
                    );
                    self.consumer_started.notify_one();
                    Ok(issue_331_mk_output(0, b"consumed", b"", 5, vec![]))
                }
                "slow_sibling" => {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        self.consumer_started.notified(),
                    )
                    .await
                    {
                        Ok(()) => Ok(issue_331_mk_output(0, b"sibling ok", b"", 10, vec![])),
                        Err(_) => Ok(issue_331_mk_output(
                            1,
                            b"",
                            b"consumer waited on slow_sibling",
                            2000,
                            vec![],
                        )),
                    }
                }
                other => unreachable!("unexpected step {other}"),
            }
        }
    }

    let producer_calls = Arc::new(AtomicUsize::new(0));
    let consumer_started = Arc::new(tokio::sync::Notify::new());
    let engine = SumexEngine::new(
        cas.clone(),
        Arc::new(OutputAndCasRunner {
            consumer_started: Arc::clone(&consumer_started),
            producer_calls: Arc::clone(&producer_calls),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );

    // Part A: live producer output refresh unblocks consumer before slow_sibling finishes.
    let res_live = engine
        .execute_patch_with_options(
            issue_331_mk_sub("acme/rq-out"),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_live.state, "PASSED");
    assert_eq!(producer_calls.load(Ordering::SeqCst), 1);

    // Part B: cached producer (EXACT_CAS) immediately restores artifact.txt and unblocks consumer.
    let res_cached = engine
        .execute_patch_with_options(
            issue_331_mk_sub("acme/rq-out"),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_cached.state, "PASSED");
    assert_eq!(producer_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        res_cached
            .steps
            .iter()
            .find(|s| s.step_id == "producer")
            .unwrap()
            .cache_hit,
        "EXACT_CAS"
    );

    // Part C: concurrency_group limit=1 stays strictly serialized across dependency levels.
    let serial_ts = r#"
        import { definePipeline, step } from "@sumex/sdk";
        export default definePipeline({
            name: "ready-queue-concurrency",
            concurrency_limits: { serial: 1 },
            steps: [
                step("s1", { command: ["true"], cache_policy: "disabled", concurrency_group: "serial" }),
                step("s2", { command: ["true"], cache_policy: "disabled", concurrency_group: "serial" }),
                step("s3", {
                    depends_on: ["s1"],
                    command: ["true"],
                    cache_policy: "disabled",
                    concurrency_group: "serial",
                }),
            ],
        });
    "#;
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), serial_ts).unwrap();
    struct SerialRunner {
        active: Arc<AtomicUsize>,
        max_active: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for SerialRunner {
        fn backend_name(&self) -> &'static str {
            "scripted_331"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
            _ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(issue_331_mk_output(0, b"ok", b"", 25, vec![]))
        }
    }
    let max_active = Arc::new(AtomicUsize::new(0));
    let serial_engine = SumexEngine::new(
        cas,
        Arc::new(SerialRunner {
            active: Arc::new(AtomicUsize::new(0)),
            max_active: Arc::clone(&max_active),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit-serial.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let res_serial = serial_engine
        .execute_patch_with_options(
            issue_331_mk_sub("acme/rq-serial"),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_serial.state, "PASSED");
    assert_eq!(res_serial.steps.len(), 3);
    assert_eq!(max_active.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn issue_337_advisory_step_failure_preserves_passing_run_diagnostics_and_siblings() {
    use std::sync::atomic::AtomicUsize;

    assert_eq!(
        crate::engine::runner::step_terminal_state(true, true),
        "PASSED"
    );
    assert_eq!(
        crate::engine::runner::step_terminal_state(true, false),
        "PASSED"
    );
    assert_eq!(
        crate::engine::runner::step_terminal_state(false, true),
        "FAILED"
    );
    assert_eq!(
        crate::engine::runner::step_terminal_state(false, false),
        "ADVISORY_FAILED"
    );
    assert_eq!(
        crate::engine::proto_conv::state_str_to_pb("ADVISORY_FAILED"),
        pb::RunState::AdvisoryFailed as i32
    );
    let sample_pb = crate::engine::proto_conv::step_to_pb(&RunStepResult {
        step_id: "adv".into(),
        state: "ADVISORY_FAILED".into(),
        cache_hit: "NONE".into(),
        duration_ms: 12,
        exit_code: 2,
        flaky_detected: false,
        raw_log_cas_hash: "sha256:abc".into(),
        runner_backend: "local".into(),
        vm_boot_ms: 0,
        worker_id: None,
        l1_cache_hits: 0,
        blobs_fetched: 0,
        output_digests: vec![],
        advisory: true,
        queue_wait_ms: 0,
    });
    assert_eq!(sample_pb.state, pb::RunState::AdvisoryFailed as i32);
    assert!(sample_pb.advisory);

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let repo_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
    std::fs::write(repo_dir.path().join("seed.txt"), "seed").unwrap();

    let pipeline_ts = r#"
        import { definePipeline, step } from "@sumex/sdk";
        export default definePipeline({
            name: "advisory-steps-e2e",
            steps: [
                step("prep", { inputs: ["seed.txt"], command: ["true"], cache_policy: "read_write" }),
                step("adv_fail", {
                    depends_on: ["prep"],
                    inputs: ["seed.txt"],
                    command: ["true"],
                    blocking: false,
                    distiller: "generic",
                    cache_policy: "read_write",
                }),
                step("adv_child", {
                    depends_on: ["adv_fail"],
                    inputs: ["seed.txt"],
                    command: ["true"],
                    blocking: false,
                    cache_policy: "disabled",
                }),
                step("adv_pass", {
                    depends_on: ["prep"],
                    inputs: ["seed.txt"],
                    command: ["true"],
                    blocking: false,
                    cache_policy: "read_write",
                }),
                step("sibling_blocking", {
                    depends_on: ["prep"],
                    inputs: ["seed.txt"],
                    command: ["true"],
                    blocking: true,
                    cancel_on_wave_failure: true,
                    cache_policy: "disabled",
                }),
                step("downstream_blocking", {
                    depends_on: ["sibling_blocking"],
                    inputs: ["seed.txt"],
                    command: ["true"],
                    blocking: true,
                    cache_policy: "disabled",
                }),
            ],
        });
    "#;
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), pipeline_ts).unwrap();

    struct AdvisoryRunner {
        adv_child_calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for AdvisoryRunner {
        fn backend_name(&self) -> &'static str {
            "scripted_337"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            step: &sumex_core::StepSpec,
            _ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            match step.id.as_str() {
                "prep" | "adv_pass" | "downstream_blocking" => {
                    Ok(issue_331_mk_output(0, b"ok\n", b"", 10, vec![]))
                }
                "adv_fail" => Ok(issue_331_mk_output(
                    2,
                    b"",
                    b"src/lib.rs:42: advisory warning boom\n",
                    15,
                    vec![],
                )),
                "adv_child" => {
                    self.adv_child_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(issue_331_mk_output(0, b"should not run", b"", 5, vec![]))
                }
                "sibling_blocking" => {
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    Ok(issue_331_mk_output(0, b"ok\n", b"", 60, vec![]))
                }
                "block_fail" => Ok(issue_331_mk_output(1, b"", b"blocking boom\n", 5, vec![])),
                "adv_cancelable" => {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    Ok(issue_331_mk_output(0, b"late\n", b"", 5000, vec![]))
                }
                other => unreachable!("unexpected step {other}"),
            }
        }
    }

    let adv_child_calls = Arc::new(AtomicUsize::new(0));
    let engine = SumexEngine::new(
        cas.clone(),
        Arc::new(AdvisoryRunner {
            adv_child_calls: Arc::clone(&adv_child_calls),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );

    // Part A: advisory failure does not fail the run, skips only adv_child, records diagnostics & CAS.
    let res1 = engine
        .execute_patch_with_options(
            issue_331_mk_sub("acme/adv-337"),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res1.state, "PASSED");
    assert_eq!(adv_child_calls.load(Ordering::SeqCst), 0);
    assert!(!res1.steps.iter().any(|s| s.step_id == "adv_child"));
    let adv_fail = res1.steps.iter().find(|s| s.step_id == "adv_fail").unwrap();
    assert_eq!(adv_fail.state, "ADVISORY_FAILED");
    assert!(adv_fail.advisory);
    assert_eq!(adv_fail.exit_code, 2);
    assert!(!adv_fail.raw_log_cas_hash.is_empty());
    assert!(
        res1.diagnostics.iter().any(|d| d.step_id == "adv_fail"),
        "expected distilled diagnostics for adv_fail"
    );
    let adv_pass = res1.steps.iter().find(|s| s.step_id == "adv_pass").unwrap();
    assert_eq!(adv_pass.state, "PASSED");
    assert!(adv_pass.advisory);
    assert_eq!(adv_pass.exit_code, 0);
    for req_id in ["prep", "sibling_blocking", "downstream_blocking"] {
        let s = res1.steps.iter().find(|s| s.step_id == req_id).unwrap();
        assert_eq!(s.state, "PASSED");
        assert!(!s.advisory);
    }
    let stored = cas.get_run(&res1.run_id).await.unwrap().unwrap();
    assert_eq!(stored.state, "PASSED");
    assert!(stored.compute_vcpu_ms > 0);
    let stored_steps: serde_json::Value = serde_json::from_str(&stored.steps_json).unwrap();
    let stored_adv = stored_steps
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step_id"] == "adv_fail")
        .unwrap();
    assert_eq!(stored_adv["state"], "ADVISORY_FAILED");
    assert_eq!(stored_adv["advisory"], true);

    // Re-running identical patch: adv_pass hits EXACT_CAS preserving advisory=true, adv_fail re-runs live.
    let res2 = engine
        .execute_patch_with_options(
            issue_331_mk_sub("acme/adv-337"),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res2.state, "PASSED");
    let adv_pass_2 = res2.steps.iter().find(|s| s.step_id == "adv_pass").unwrap();
    assert_eq!(adv_pass_2.cache_hit, "EXACT_CAS");
    assert!(adv_pass_2.advisory);
    let adv_fail_2 = res2.steps.iter().find(|s| s.step_id == "adv_fail").unwrap();
    assert_eq!(adv_fail_2.cache_hit, "NONE");
    assert_eq!(adv_fail_2.state, "ADVISORY_FAILED");

    // Part B: blocking failure still fails run and cancels advisory cancel_on_wave_failure sibling with advisory=true.
    let part_b_ts = r#"
        import { definePipeline, step } from "@sumex/sdk";
        export default definePipeline({
            name: "blocking-cancels-advisory",
            steps: [
                step("block_fail", {
                    inputs: ["seed.txt"],
                    command: ["true"],
                    blocking: true,
                    cache_policy: "disabled",
                }),
                step("adv_cancelable", {
                    inputs: ["seed.txt"],
                    command: ["true"],
                    blocking: false,
                    cancel_on_wave_failure: true,
                    cache_policy: "disabled",
                }),
            ],
        });
    "#;
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), part_b_ts).unwrap();
    let res3 = engine
        .execute_patch_with_options(
            issue_331_mk_sub("acme/adv-337-cancel"),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res3.state, "FAILED");
    let adv_cncl = res3
        .steps
        .iter()
        .find(|s| s.step_id == "adv_cancelable")
        .unwrap();
    assert_eq!(adv_cncl.state, "CANCELLED");
    assert!(adv_cncl.advisory);
}

#[tokio::test]
async fn issue_334_on_demand_steps_skipped_by_default_and_reuse_cas_prerequisites_when_targeted() {
    use std::sync::atomic::AtomicUsize;

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let repo_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
    std::fs::write(repo_dir.path().join("seed.txt"), "seed").unwrap();

    let pipeline_ts = r#"
        import { definePipeline, step } from "@sumex/sdk";
        export default definePipeline({
            name: "on-demand-engine",
            steps: [
                step("prep", { inputs: ["seed.txt"], command: ["true"], cache_policy: "read_write" }),
                step("unit", { depends_on: ["prep"], inputs: ["seed.txt"], command: ["true"], cache_policy: "read_write" }),
                step("deep_fuzz", {
                    depends_on: ["prep"],
                    inputs: ["seed.txt"],
                    command: ["true"],
                    on_demand: true,
                    concurrency_group: "heavy",
                    cache_policy: "read_write",
                }),
                step("deep_report", {
                    depends_on: ["deep_fuzz"],
                    inputs: ["seed.txt"],
                    command: ["true"],
                    on_demand: true,
                    cache_policy: "read_write",
                }),
            ],
        });
    "#;
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), pipeline_ts).unwrap();

    // Direct unit checks for resolve_target_execution_plan.
    let dag = sumex_dsl::evaluate_pipeline_ts(pipeline_ts).unwrap();
    let (default_waves, default_targets) = crate::engine::runner::resolve_target_execution_plan(
        &dag,
        &[sumex_core::Stage::PrePr],
        &[],
    )
    .unwrap();
    assert_eq!(default_waves, vec![vec!["prep"], vec!["unit"]]);
    assert!(default_targets.is_empty());

    let (_, req_targets) = crate::engine::runner::resolve_target_execution_plan(
        &dag,
        &[sumex_core::Stage::PrePr],
        &["unit".into()],
    )
    .unwrap();
    assert_eq!(req_targets, vec!["unit"]);

    let (opt_waves, opt_targets) = crate::engine::runner::resolve_target_execution_plan(
        &dag,
        &[sumex_core::Stage::PrePr],
        &["deep_fuzz".into()],
    )
    .unwrap();
    assert_eq!(opt_waves, vec![vec!["prep"], vec!["deep_fuzz"]]);
    assert_eq!(opt_targets, vec!["prep", "deep_fuzz"]);

    struct CountingRunner {
        prep_calls: Arc<AtomicUsize>,
        fuzz_calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for CountingRunner {
        fn backend_name(&self) -> &'static str {
            "scripted_334"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            step: &sumex_core::StepSpec,
            _ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            match step.id.as_str() {
                "prep" => {
                    self.prep_calls.fetch_add(1, Ordering::SeqCst);
                }
                "deep_fuzz" => {
                    self.fuzz_calls.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
            Ok(issue_331_mk_output(0, b"ok\n", b"", 5, vec![]))
        }
    }

    let prep_calls = Arc::new(AtomicUsize::new(0));
    let fuzz_calls = Arc::new(AtomicUsize::new(0));
    let engine = SumexEngine::new(
        cas,
        Arc::new(CountingRunner {
            prep_calls: Arc::clone(&prep_calls),
            fuzz_calls: Arc::clone(&fuzz_calls),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );

    // 1. Default pre_pr skips deep_fuzz and deep_report.
    let mut sub_default = issue_331_mk_sub("acme/od-334");
    sub_default.stages = vec![sumex_core::Stage::PrePr];
    let res_default = engine
        .execute_patch_with_options(
            sub_default,
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_default.state, "PASSED");
    let mut ids_default: Vec<&str> = res_default
        .steps
        .iter()
        .map(|s| s.step_id.as_str())
        .collect();
    ids_default.sort();
    assert_eq!(ids_default, vec!["prep", "unit"]);
    assert_eq!(prep_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fuzz_calls.load(Ordering::SeqCst), 0);

    // 2. Targeted deep_fuzz pulls prep (EXACT_CAS hit, zero re-exec) and runs deep_fuzz live.
    let mut sub_fuzz = issue_331_mk_sub("acme/od-334");
    sub_fuzz.target_steps = vec!["deep_fuzz".into()];
    let res_fuzz = engine
        .execute_patch_with_options(
            sub_fuzz,
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_fuzz.state, "PASSED");
    assert_eq!(prep_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fuzz_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        res_fuzz
            .steps
            .iter()
            .find(|s| s.step_id == "prep")
            .unwrap()
            .cache_hit,
        "EXACT_CAS"
    );
    assert_eq!(
        res_fuzz
            .steps
            .iter()
            .find(|s| s.step_id == "deep_fuzz")
            .unwrap()
            .cache_hit,
        "NONE"
    );

    // 3. Targeted deep_report hits EXACT_CAS for both prep and deep_fuzz.
    let mut sub_rep = issue_331_mk_sub("acme/od-334");
    sub_rep.target_steps = vec!["deep_report".into()];
    let res_rep = engine
        .execute_patch_with_options(
            sub_rep,
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_rep.state, "PASSED");
    assert_eq!(prep_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fuzz_calls.load(Ordering::SeqCst), 1);
    for hit_id in ["prep", "deep_fuzz"] {
        assert_eq!(
            res_rep
                .steps
                .iter()
                .find(|s| s.step_id == hit_id)
                .unwrap()
                .cache_hit,
            "EXACT_CAS"
        );
    }
    assert_eq!(
        res_rep
            .steps
            .iter()
            .find(|s| s.step_id == "deep_report")
            .unwrap()
            .cache_hit,
        "NONE"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn issue_384_execute_patch_reports_relative_path_on_permission_denied_materialization() {
    use std::os::unix::fs::PermissionsExt;

    struct RestorePerms(std::path::PathBuf, u32);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let ws_dir = dir.path().join("ws");
    let secret = ws_dir.join("private/secret.txt");
    std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
    std::fs::write(&secret, b"secret").unwrap();
    let _restore = RestorePerms(secret.clone(), 0o644);
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&secret).is_ok() {
        return;
    }

    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    );
    let mut sub = issue_331_mk_sub("acme/issue-384");
    sub.base_commit = String::new();
    let err = engine
        .execute_patch_with_options(
            sub,
            TrustedExecutionOptions {
                trusted_base_repo: Some(ws_dir.clone()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("failed to materialize virtual workspace"),
        "unexpected error message: {msg}"
    );
    assert!(
        msg.contains("private/secret.txt"),
        "expected relative path in error message: {msg}"
    );
    assert!(
        !msg.contains(&ws_dir.display().to_string()),
        "error message leaked host workspace path: {msg}"
    );
}

#[tokio::test]
async fn issue_373_cross_run_step_concurrency_max_parallel_1_and_fast_lane_priority() {
    use std::sync::atomic::AtomicUsize;

    struct TrackingRunner {
        active_cov: Arc<AtomicUsize>,
        peak_cov: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl sumex_runner::SandboxRunner for TrackingRunner {
        fn backend_name(&self) -> &'static str {
            "tracking_mock"
        }

        async fn execute_step(
            &self,
            _ws: &std::path::Path,
            step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            if step.id == "test-coverage" {
                let cur = self.active_cov.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak_cov.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(35)).await;
                self.active_cov.fetch_sub(1, Ordering::SeqCst);
            }
            Ok(sumex_runner::StepExecutionOutput {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: Vec::new(),
                duration_ms: 5,
                vm_boot_ms: 0,
                runner_backend: "tracking_mock".into(),
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                compile_cache_seed_outcome: None,
                compile_cache_seed_ms: 0,
                compiler_cache_hits: 0,
                compiler_cache_misses: 0,
                seed_hydration_outcome: None,
                seed_hydration_ms: 0,
                mutant_cache_updates: Vec::new(),
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
    std::fs::write(repo_dir.path().join("lib.rs"), "pub fn ok() {}\n").unwrap();
    let pipeline_ts = r#"
        import { definePipeline, step } from "@sumex/sdk";
        export default definePipeline({
            name: "issue-373-burst",
            steps: [
                step("test-coverage", {
                    command: ["true"],
                    inputs: ["lib.rs"],
                    cache_policy: "disabled",
                    concurrency: { group: "cargo-llvm-cov", max_parallel: 1 },
                    priority: "heavy",
                }),
                step("fmt", {
                    command: ["true"],
                    inputs: ["lib.rs"],
                    cache_policy: "disabled",
                    priority: "light",
                }),
            ],
        });
    "#;
    std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), pipeline_ts).unwrap();

    // Direct verification that sort_wave_lpt orders High -> Normal -> Low.
    let dag = sumex_dsl::evaluate_pipeline_ts(pipeline_ts).unwrap();
    let mut wave = vec!["test-coverage".to_string(), "fmt".to_string()];
    crate::engine::runner::sort_wave_lpt(&mut wave, &dag, &std::collections::HashMap::new());
    assert_eq!(wave, vec!["fmt", "test-coverage"]);

    let active_cov = Arc::new(AtomicUsize::new(0));
    let peak_cov = Arc::new(AtomicUsize::new(0));
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(TrackingRunner {
            active_cov: active_cov.clone(),
            peak_cov: peak_cov.clone(),
        }),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    ));

    let mut handles = Vec::new();
    for idx in 0..3 {
        let eng = engine.clone();
        let ws = repo_dir.path().to_path_buf();
        handles.push(tokio::spawn(async move {
            let mut sub = issue_331_mk_sub(&format!("acme/burst-{idx}"));
            sub.base_commit = String::new();
            eng.execute_patch_with_options(
                sub,
                TrustedExecutionOptions {
                    trusted_base_repo: Some(ws),
                    ..Default::default()
                },
                None,
            )
            .await
        }));
    }
    for h in handles {
        let res = h.await.unwrap().unwrap();
        assert_eq!(res.state, "PASSED");
    }
    assert_eq!(peak_cov.load(Ordering::SeqCst), 1);
    assert_eq!(active_cov.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn issue_451_lane_promotion_guard_drop_fails_closed_demotes_and_prunes_lane() {
    let lane = ("org/repo".to_string(), "base1".to_string());
    let other_lane = ("org/other".to_string(), "base2".to_string());
    let low_auto = PolicyEvaluation {
        risk_level: sumex_policy::RiskLevel::Low,
        decision: PolicyDecision::AutoMerge,
        violations: vec![],
        blast_radius_score: 0.01,
        blast_radius_contributors: vec![],
    };
    let mk_meta = |lk: &(String, String)| MergeEntryMeta {
        lane_key: lk.clone(),
        apply_unified_diff: false,
        is_agent: false,
        force_high_risk_isolation: false,
        trusted_pipeline_ts: None,
        base_repo: None,
        touched_paths: vec!["a.txt".into()],
        policy_files: vec![],
        individual_policy: low_auto.clone(),
        pr_number: None,
        head_sha: None,
        epoch_cancel_tx: None,
    };

    // Case 1: Dropping unfinished guard while P3 remains in lane demotes P1/P2, records Failed for P2 only,
    // cancels/resets P3, leaves other lane untouched, and clears entries for P1/P2.
    {
        let mq = std::sync::Mutex::new(SpeculativeMergeQueue::new());
        let coord = Arc::new(crate::engine::merge_queue_exec::SpeculativeQueueCoordinator::new());
        let (p3_tx, p3_rx) = tokio::sync::watch::channel(false);
        let e3 = {
            let mut lock = mq.lock().unwrap();
            assert!(lock.enqueue(dummy_patch("P1", &lane.0, &lane.1)));
            assert!(lock.enqueue(dummy_patch("P2", &lane.0, &lane.1)));
            assert!(lock.enqueue(dummy_patch("P3", &lane.0, &lane.1)));
            assert!(lock.enqueue(dummy_patch("O1", &other_lane.0, &other_lane.1)));
            let _ = lock.plan_speculative_batches(4);
            let e1 = lock.speculation_epoch("P1").unwrap();
            let e2 = lock.speculation_epoch("P2").unwrap();
            let e3 = lock.speculation_epoch("P3").unwrap();
            assert!(lock.report_outcome_for_epoch("P2", Some(e2), true).accepted);
            let r1 = lock.report_outcome_for_epoch("P1", Some(e1), true);
            assert_eq!(r1.status_after, Some(QueueItemStatus::Merged));
            lock.begin_lane_promotion(&lane.0, &lane.1);
            e3
        };
        coord.register_entry("P1".into(), mk_meta(&lane));
        coord.register_entry("P2".into(), mk_meta(&lane));
        coord.register_entry("P3".into(), mk_meta(&lane));
        coord.register_epoch_cancel("P3", e3, p3_tx);
        let lane_guard = coord.lock_lane_merge(&lane).await;
        drop(lane_guard);

        let guard = LanePromotionGuard::new(
            &mq,
            Arc::clone(&coord),
            lane.clone(),
            "P1".into(),
            vec!["P1".into(), "P2".into()],
        );
        drop(guard);

        {
            let lock = mq.lock().unwrap();
            assert!(!lock.is_lane_promoting(&lane.0, &lane.1));
            let (active, merged, rejected) = lock.snapshot();
            assert!(merged.is_empty());
            assert_eq!(rejected, vec!["P1", "P2"]);
            let p3 = active.iter().find(|p| p.patch_id == "P3").unwrap();
            assert_eq!(p3.status, QueueItemStatus::Pending);
            assert!(lock.speculation_epoch("P3").is_none());
            let o1 = active.iter().find(|p| p.patch_id == "O1").unwrap();
            assert_eq!(o1.status, QueueItemStatus::Speculating);
        }
        assert!(*p3_rx.borrow(), "P3 epoch cancel must fire on guard drop");
        assert!(coord.entry_meta("P1").is_none());
        assert!(coord.entry_meta("P2").is_none());
        assert!(coord.entry_meta("P3").is_some());
        assert_eq!(
            coord.take_promoted_outcome("P2"),
            Some(MergeExecutionStatus::Failed)
        );
        assert_eq!(coord.take_promoted_outcome("P1"), None);
    }

    // Case 2: Dropping unfinished guard when lane is now empty prunes lane_promoted, lane_head_oid, and lane_merge_locks.
    {
        let mq = std::sync::Mutex::new(SpeculativeMergeQueue::new());
        let coord = Arc::new(crate::engine::merge_queue_exec::SpeculativeQueueCoordinator::new());
        {
            let mut lock = mq.lock().unwrap();
            assert!(lock.enqueue(dummy_patch("H1", &lane.0, &lane.1)));
            assert!(lock.enqueue(dummy_patch("W2", &lane.0, &lane.1)));
            let _ = lock.plan_speculative_batches(4);
            let e1 = lock.speculation_epoch("H1").unwrap();
            let e2 = lock.speculation_epoch("W2").unwrap();
            assert!(lock.report_outcome_for_epoch("W2", Some(e2), true).accepted);
            assert!(lock.report_outcome_for_epoch("H1", Some(e1), true).accepted);
            lock.begin_lane_promotion(&lane.0, &lane.1);
        }
        coord.register_entry("H1".into(), mk_meta(&lane));
        coord.register_entry("W2".into(), mk_meta(&lane));
        coord.set_lane_head_oid(&lane, Some("a".repeat(40)), true);
        coord.record_promoted_layers(
            &lane,
            vec![PromotedLayer {
                patch_id: "OLD".into(),
                unified_diff: String::new(),
                extra_files: vec![],
                apply_unified_diff: false,
                is_agent: false,
                force_high_risk_isolation: false,
                trusted_pipeline_ts: None,
                touched_paths: vec![],
                policy_files: vec![],
            }],
            true,
        );
        let lane_lock = coord.lock_lane_merge(&lane).await;
        drop(lane_lock);
        assert!(coord.has_lane_merge_lock(&lane));

        let woken = coord.notify.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        let guard = LanePromotionGuard::new(
            &mq,
            Arc::clone(&coord),
            lane.clone(),
            "H1".into(),
            vec!["H1".into(), "W2".into()],
        );
        drop(guard);

        tokio::time::timeout(std::time::Duration::from_secs(1), woken)
            .await
            .expect("empty lane guard drop must notify waiters");
        assert_eq!(coord.promoted_layer_count(&lane), 0);
        assert!(coord.lane_head_oid(&lane).is_none());
        assert!(!coord.has_lane_merge_lock(&lane));
        assert_eq!(
            coord.take_promoted_outcome("W2"),
            Some(MergeExecutionStatus::Failed)
        );
    }

    // Case 3: Calling finish_locked prevents Drop from demoting merged patches or recording Failed outcome.
    {
        let mq = std::sync::Mutex::new(SpeculativeMergeQueue::new());
        let coord = Arc::new(crate::engine::merge_queue_exec::SpeculativeQueueCoordinator::new());
        {
            let mut lock = mq.lock().unwrap();
            assert!(lock.enqueue(dummy_patch("F1", &lane.0, &lane.1)));
            assert!(lock.enqueue(dummy_patch("F2", &lane.0, &lane.1)));
            let _ = lock.plan_speculative_batches(4);
            let e1 = lock.speculation_epoch("F1").unwrap();
            let e2 = lock.speculation_epoch("F2").unwrap();
            assert!(lock.report_outcome_for_epoch("F2", Some(e2), true).accepted);
            assert!(lock.report_outcome_for_epoch("F1", Some(e1), true).accepted);
            lock.begin_lane_promotion(&lane.0, &lane.1);
        }
        coord.register_entry("F1".into(), mk_meta(&lane));
        coord.register_entry("F2".into(), mk_meta(&lane));
        let mut guard = LanePromotionGuard::new(
            &mq,
            Arc::clone(&coord),
            lane.clone(),
            "F1".into(),
            vec!["F1".into(), "F2".into()],
        );
        {
            let mut lock = mq.lock().unwrap();
            guard.finish_locked(&mut lock);
        }
        drop(guard);
        let (_, merged, rejected) = mq.lock().unwrap().snapshot();
        assert_eq!(merged, vec!["F1", "F2"]);
        assert!(rejected.is_empty());
        assert!(coord.take_promoted_outcome("F2").is_none());
    }
}

#[tokio::test]
async fn issue_451_release_resources_before_queue_wait_drops_workspace_and_permit() {
    let sem = Arc::new(tokio::sync::Semaphore::new(1));
    let mut run_permit = Some(sem.clone().try_acquire_owned().unwrap());
    assert_eq!(sem.available_permits(), 0);

    let ws = VirtualWorkspace::materialize_with_options(None, "", "", &[], false).unwrap();
    let ws_root = ws.root.clone();
    assert!(ws_root.exists());
    let mut initial_ws_opt = Some(ws);

    release_resources_before_queue_wait(&mut run_permit, &mut initial_ws_opt);

    assert!(run_permit.is_none());
    assert!(initial_ws_opt.is_none());
    assert_eq!(sem.available_permits(), 1);
    assert!(
        !ws_root.exists(),
        "VirtualWorkspace tempdir must be removed before waiting"
    );

    // Idempotent when called again with both options already None.
    release_resources_before_queue_wait(&mut run_permit, &mut initial_ws_opt);
    assert_eq!(sem.available_permits(), 1);
}

#[tokio::test]
async fn issue_482_engine_mints_injects_redacts_and_revokes_ephemeral_release_token() {
    use std::sync::Mutex;

    struct StubReleaseTokenProvider {
        minted_token: String,
        mint_calls: Mutex<Vec<String>>,
        revoke_calls: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl crate::engine::ReleaseTokenProvider for StubReleaseTokenProvider {
        async fn mint_release_token(&self, repo: &str) -> anyhow::Result<String> {
            self.mint_calls.lock().unwrap().push(repo.to_string());
            Ok(self.minted_token.clone())
        }
        async fn revoke_release_token(&self, token: &str) {
            self.revoke_calls.lock().unwrap().push(token.to_string());
        }
    }

    struct CaptureRunner {
        exit_code: i32,
        seen_envs: Mutex<Vec<(String, std::collections::BTreeMap<String, String>)>>,
    }

    #[async_trait::async_trait]
    impl SandboxRunner for CaptureRunner {
        fn backend_name(&self) -> &'static str {
            "capture_stub"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            step: &sumex_core::StepSpec,
            ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            self.seen_envs
                .lock()
                .unwrap()
                .push((step.id.clone(), ctx.ephemeral_release_env.clone()));
            let echoed = ctx
                .ephemeral_release_env
                .get("GH_TOKEN")
                .cloned()
                .unwrap_or_default();
            Ok(sumex_runner::StepExecutionOutput {
                exit_code: self.exit_code,
                stdout: format!("out={echoed}").into_bytes(),
                stderr: format!("err={echoed}").into_bytes(),
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "capture_stub".into(),
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                compile_cache_seed_outcome: None,
                compile_cache_seed_ms: 0,
                compiler_cache_hits: 0,
                compiler_cache_misses: 0,
                seed_hydration_outcome: None,
                seed_hydration_ms: 0,
                mutant_cache_updates: Vec::new(),
            })
        }
    }

    let synth_tok = format!("ghs_{}", "m".repeat(36));
    let pipeline = r#"
import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "rel-test",
  steps: [
    step("build", { stage: "release", isolation: "auto", cache_policy: "disabled", command: ["true"] }),
    step("cacheable", { stage: "release", isolation: "ephemeral_vm", cache_policy: "read_write", env_allowlist: ["GH_TOKEN"], command: ["true"] }),
    step("publish", { stage: "release", isolation: "ephemeral_vm", cache_policy: "disabled", env_allowlist: ["GH_TOKEN"], command: ["true"] }),
  ],
});
"#;

    for exit_code in [0, 1] {
        let dir = tempfile::tempdir().unwrap();
        let cas = sumex_core::CasStore::open(dir.path().join("cas"))
            .await
            .unwrap();
        let provider = Arc::new(StubReleaseTokenProvider {
            minted_token: synth_tok.clone(),
            mint_calls: Mutex::new(Vec::new()),
            revoke_calls: Mutex::new(Vec::new()),
        });
        let runner = Arc::new(CaptureRunner {
            exit_code,
            seen_envs: Mutex::new(Vec::new()),
        });
        let engine = SumexEngine::new(
            cas.clone(),
            runner.clone(),
            None,
            None,
            sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
            None,
            sumex_policy::SecretVault::new(),
        )
        .with_release_token_provider(provider.clone());

        let extra_files = vec![sumex_core::FileDelta {
            path: ".sumex/pipeline.ts".into(),
            op: sumex_core::FileDeltaOp::Upsert,
            content: pipeline.as_bytes().to_vec(),
            mode: None,
        }];
        let sub = PatchSubmission {
            repo_id: "fike/uirapia".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: sumex_policy::AuditActor {
                kind: "HUMAN".into(),
                identity: "github-tag".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![sumex_core::Stage::Release],
            speculative_queue: false,
            preapplied_diff: true,
        };

        // 1. Authoritative release run mints, injects GH_TOKEN + GH_REPO ONLY into `publish`,
        //    redacts echoed token from raw CAS log, and revokes token on both pass and fail.
        let repo_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
        std::fs::write(repo_dir.path().join(".sumex/pipeline.ts"), pipeline).unwrap();
        let res = engine
            .execute_patch_with_options(
                sub.clone(),
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                    authoritative_release_tag: Some("v0.5.0".into()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(*provider.mint_calls.lock().unwrap(), vec!["fike/uirapia"]);
        assert_eq!(
            *provider.revoke_calls.lock().unwrap(),
            vec![synth_tok.clone()]
        );
        let seen = runner.seen_envs.lock().unwrap().clone();
        assert_eq!(seen.len(), 3);
        for (sid, env) in &seen {
            if sid == "publish" {
                assert_eq!(env.get("GH_TOKEN"), Some(&synth_tok));
                assert_eq!(env.get("GH_REPO").map(String::as_str), Some("fike/uirapia"));
            } else {
                assert!(env.is_empty(), "step {sid} must not receive release env");
            }
        }
        let pub_step = res.steps.iter().find(|s| s.step_id == "publish").unwrap();
        let raw_log = cas.get_blob(&pub_step.raw_log_cas_hash).await.unwrap();
        let raw_text = String::from_utf8_lossy(&raw_log);
        assert!(
            !raw_text.contains(&synth_tok),
            "raw CAS log leaked minted GH_TOKEN: {raw_text}"
        );
        assert!(
            raw_text.contains("[REDACTED"),
            "expected redaction marker in CAS log: {raw_text}"
        );

        // 2. Non-authoritative run (missing authoritative_release_tag) never mints.
        provider.mint_calls.lock().unwrap().clear();
        provider.revoke_calls.lock().unwrap().clear();
        runner.seen_envs.lock().unwrap().clear();
        let mut non_auth_sub = sub;
        non_auth_sub.extra_files = extra_files;
        let _ = engine
            .execute_patch_with_options(
                non_auth_sub,
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir.path().to_path_buf()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(provider.mint_calls.lock().unwrap().is_empty());
        assert!(provider.revoke_calls.lock().unwrap().is_empty());
        assert!(
            runner
                .seen_envs
                .lock()
                .unwrap()
                .iter()
                .all(|(_, e)| e.is_empty())
        );

        // 3. Exhaustively verify every compute_authoritative_release precondition & blocklist prefix.
        let clean_eval = sumex_policy::PolicyEvaluation {
            risk_level: sumex_policy::RiskLevel::Low,
            decision: sumex_policy::PolicyDecision::AutoMerge,
            violations: vec![],
            blast_radius_score: 0.0,
            blast_radius_contributors: vec![],
        };
        let rel_stages = [sumex_core::Stage::Release];
        assert!(
            crate::engine::runner::helpers::compute_authoritative_release(
                Some("v1.0.0"),
                &clean_eval,
                true,
                true,
                false,
                &rel_stages,
            )
        );
        assert!(
            !crate::engine::runner::helpers::compute_authoritative_release(
                Some("v1.0.0"),
                &clean_eval,
                false,
                true,
                false,
                &rel_stages,
            )
        );
        assert!(
            !crate::engine::runner::helpers::compute_authoritative_release(
                Some("v1.0.0"),
                &clean_eval,
                true,
                false,
                false,
                &rel_stages,
            )
        );
        assert!(
            !crate::engine::runner::helpers::compute_authoritative_release(
                Some("v1.0.0"),
                &clean_eval,
                true,
                true,
                true,
                &rel_stages,
            )
        );
        assert!(
            !crate::engine::runner::helpers::compute_authoritative_release(
                Some("v1.0.0"),
                &clean_eval,
                true,
                true,
                false,
                &[sumex_core::Stage::PrePr],
            )
        );
        let mut blocked_eval = clean_eval.clone();
        blocked_eval.decision = sumex_policy::PolicyDecision::Block;
        assert!(
            !crate::engine::runner::helpers::compute_authoritative_release(
                Some("v1.0.0"),
                &blocked_eval,
                true,
                true,
                false,
                &rel_stages,
            )
        );
        for prefix in [
            "PIPELINE_MODIFIED: .sumex/pipeline.ts",
            "TEST_ASSERTIONS_REMOVED: delta -1",
            "BRANCH_DIFF_TRUNCATED: cap",
            "BRANCH_DIFF_UNAVAILABLE: missing",
        ] {
            let mut v_eval = clean_eval.clone();
            v_eval.violations = vec![prefix.into()];
            assert!(
                !crate::engine::runner::helpers::compute_authoritative_release(
                    Some("v1.0.0"),
                    &v_eval,
                    true,
                    true,
                    false,
                    &rel_stages,
                ),
                "expected violation prefix '{prefix}' to deny authoritative release"
            );
        }
    }
}
