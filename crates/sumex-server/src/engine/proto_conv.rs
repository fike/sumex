// SPDX-License-Identifier: Apache-2.0

use super::pb;
use super::types::{RunResult, RunStepResult};
use sumex_core::cas::unix_now_ms;
use sumex_policy::PolicyEvaluation;

pub fn run_result_to_completed_event(result: &RunResult) -> pb::RunEvent {
    pb::RunEvent {
        run_id: result.run_id.clone(),
        timestamp_unix_ms: unix_now_ms(),
        payload: Some(pb::run_event::Payload::RunCompleted(
            pb::RunCompletedEvent {
                final_state: state_str_to_pb(&result.state),
                patch_to_feedback_ms: result.patch_to_feedback_ms,
                steps: result.steps.iter().map(step_to_pb).collect(),
                policy: Some(policy_to_pb(&result.policy)),
                provenance_cas_hash: result.provenance_cas_hash.clone(),
                provenance_bundle_cas_hash: result
                    .provenance_bundle_cas_hash
                    .clone()
                    .unwrap_or_default(),
                eval_verdicts: result
                    .eval_verdicts
                    .iter()
                    .map(eval_verdict_to_pb)
                    .collect(),
            },
        )),
    }
}

pub fn eval_verdict_to_pb(v: &sumex_distill::EvalVerdict) -> pb::EvalVerdictSummary {
    pb::EvalVerdictSummary {
        eval_id: v.eval_id.clone(),
        model: v.model.clone(),
        passed: v.passed,
        score: v.score,
        reasoning: v.reasoning.clone(),
    }
}

pub fn state_str_to_pb(state: &str) -> i32 {
    match state {
        "QUEUED" => pb::RunState::Queued as i32,
        "RUNNING" => pb::RunState::Running as i32,
        "PASSED" => pb::RunState::Passed as i32,
        "FAILED" => pb::RunState::Failed as i32,
        "BLOCKED_BY_POLICY" => pb::RunState::BlockedByPolicy as i32,
        "CANCELLED" => pb::RunState::Cancelled as i32,
        "ADVISORY_FAILED" => pb::RunState::AdvisoryFailed as i32,
        _ => pb::RunState::Unspecified as i32,
    }
}

pub fn policy_to_pb(p: &PolicyEvaluation) -> pb::PolicySummary {
    pb::PolicySummary {
        risk_level: p.risk_level.as_str().to_string(),
        decision: p.decision.as_str().to_string(),
        violations: p.violations.clone(),
        blast_radius_score: p.blast_radius_score,
        blast_radius_contributors: p.blast_radius_contributors.clone(),
    }
}

pub fn step_to_pb(s: &RunStepResult) -> pb::StepSummary {
    let cache_hit = match s.cache_hit.as_str() {
        "EXACT_CAS" => pb::CacheHitKind::CacheHitExactCas as i32,
        "AST_EARLY_CUTOFF" => pb::CacheHitKind::CacheHitAstEarlyCutoff as i32,
        _ => pb::CacheHitKind::CacheHitNone as i32,
    };
    pb::StepSummary {
        step_id: s.step_id.clone(),
        state: state_str_to_pb(&s.state),
        cache_hit,
        duration_ms: s.duration_ms,
        exit_code: s.exit_code,
        flaky_detected: s.flaky_detected,
        raw_log_cas_hash: s.raw_log_cas_hash.clone(),
        runner_backend: s.runner_backend.clone(),
        vm_boot_ms: s.vm_boot_ms,
        worker_id: s.worker_id.clone().unwrap_or_default(),
        l1_cache_hits: s.l1_cache_hits,
        blobs_fetched: s.blobs_fetched,
        advisory: s.advisory,
        queue_wait_ms: s.queue_wait_ms,
    }
}
