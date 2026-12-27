// SPDX-License-Identifier: Apache-2.0

use super::pb;
use super::types::{PatchSubmission, RunStepResult, TrustedExecutionOptions};
use std::time::Instant;
use sumex_core::VirtualWorkspace;
use sumex_distill::{DistilledDiagnostics, EvalVerdict};
use sumex_policy::PolicyEvaluation;
use tokio::sync::{broadcast, mpsc};

pub(super) struct DagExecutionOutcome {
    pub(super) dag: sumex_core::DagSpec,
    pub(super) pipeline_sha256: Option<String>,
    pub(super) step_results: Vec<RunStepResult>,
    pub(super) diagnostics: Vec<DistilledDiagnostics>,
    pub(super) eval_verdicts: Vec<EvalVerdict>,
    pub(super) any_failed: bool,
}

pub(super) struct WaveFailure {
    pub(super) err: anyhow::Error,
    pub(super) step_results: Vec<RunStepResult>,
    pub(super) diagnostics: Vec<DistilledDiagnostics>,
    pub(super) dag: Option<Box<sumex_core::DagSpec>>,
}

pub(super) struct PatchCoreInput<'a> {
    pub(super) run_id: &'a str,
    pub(super) tx: &'a broadcast::Sender<pb::RunEvent>,
    pub(super) queued_in_mq: &'a mut bool,
    pub(super) run_permit: &'a mut Option<tokio::sync::OwnedSemaphorePermit>,
    pub(super) sub: PatchSubmission,
    pub(super) options: TrustedExecutionOptions,
    pub(super) observer: Option<mpsc::Sender<pb::RunEvent>>,
}

pub(super) struct AbortQueuedWaitInput<'a> {
    pub(super) outcome: QueueWaitOutcome,
    pub(super) cancel_reason: &'a str,
    pub(super) wait_timeout: std::time::Duration,
    pub(super) run_id: &'a str,
    pub(super) lane_key: &'a (String, String),
    pub(super) queued_in_mq: &'a mut bool,
    pub(super) sub: &'a PatchSubmission,
    pub(super) tx: &'a broadcast::Sender<pb::RunEvent>,
    pub(super) observer: Option<&'a mpsc::Sender<pb::RunEvent>>,
    pub(super) t0: Instant,
    pub(super) policy_eval: PolicyEvaluation,
}

pub(super) enum QueueWaitOutcome {
    Notified,
    Cancelled,
    TimedOut,
}

pub(super) struct SingleRunInput {
    pub(super) run_id: String,
    pub(super) sub: PatchSubmission,
    pub(super) options: TrustedExecutionOptions,
    pub(super) observer: Option<mpsc::Sender<pb::RunEvent>>,
    pub(super) ws: VirtualWorkspace,
    pub(super) policy_eval: PolicyEvaluation,
    pub(super) t0: Instant,
}

pub(super) struct TerminalRunInput<'a> {
    pub(super) run_id: &'a str,
    pub(super) sub: &'a PatchSubmission,
    pub(super) tx: &'a broadcast::Sender<pb::RunEvent>,
    pub(super) observer: Option<&'a mpsc::Sender<pb::RunEvent>>,
    pub(super) virtual_tree_hash: &'a str,
    pub(super) final_state: &'a str,
    pub(super) patch_to_feedback_ms: u64,
    pub(super) policy_eval: PolicyEvaluation,
    pub(super) steps: Vec<RunStepResult>,
    pub(super) diagnostics: Vec<DistilledDiagnostics>,
    pub(super) eval_verdicts: Vec<EvalVerdict>,
    pub(super) dag: Option<&'a sumex_core::DagSpec>,
    pub(super) pipeline_sha256: Option<&'a str>,
    pub(super) head_sha: Option<&'a str>,
    pub(super) best_effort: bool,
}

pub(super) struct ProvenanceAuditInput<'a> {
    pub(super) run_id: &'a str,
    pub(super) sub: &'a PatchSubmission,
    pub(super) virtual_tree_hash: &'a str,
    pub(super) run_state: &'a str,
    pub(super) policy_eval: &'a PolicyEvaluation,
    pub(super) steps: &'a [RunStepResult],
    pub(super) dag: Option<&'a sumex_core::DagSpec>,
    pub(super) pipeline_sha256: Option<&'a str>,
    pub(super) head_sha: Option<&'a str>,
    pub(super) allow_provenance_signing: bool,
    pub(super) force_high_risk_isolation: bool,
}

pub(super) struct DagRunInput<'a> {
    pub(super) run_id: &'a str,
    pub(super) tx: &'a broadcast::Sender<pb::RunEvent>,
    pub(super) sub: &'a PatchSubmission,
    pub(super) options: &'a TrustedExecutionOptions,
    pub(super) observer: Option<&'a mpsc::Sender<pb::RunEvent>>,
    pub(super) ws: &'a VirtualWorkspace,
    pub(super) policy_eval: &'a PolicyEvaluation,
    pub(super) cancel_rx_run: Option<tokio::sync::watch::Receiver<bool>>,
}

pub(super) struct WaveCancelNotice<'a> {
    pub(super) cas: &'a sumex_core::CasStore,
    pub(super) tx: &'a broadcast::Sender<pb::RunEvent>,
    pub(super) observer: Option<&'a mpsc::Sender<pb::RunEvent>>,
    pub(super) run_id: &'a str,
    pub(super) step_id: &'a str,
    pub(super) runner_backend: &'a str,
    pub(super) duration_ms: u64,
    pub(super) advisory: bool,
}
