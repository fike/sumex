// SPDX-License-Identifier: Apache-2.0

use crate::{CliGrpcTlsOptions, pb};
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::fmt::Write as _;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct JsonPolicySummary {
    pub(crate) risk_level: String,
    pub(crate) decision: String,
    pub(crate) violations: Vec<String>,
    pub(crate) blast_radius_score: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) blast_radius_contributors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct JsonEvalVerdict {
    pub(crate) eval_id: String,
    pub(crate) model: String,
    pub(crate) passed: bool,
    pub(crate) score: f64,
    pub(crate) reasoning: String,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct JsonStepSummary {
    pub(crate) step_id: String,
    pub(crate) state: &'static str,
    pub(crate) cache_hit: &'static str,
    pub(crate) duration_ms: u64,
    pub(crate) exit_code: i32,
    pub(crate) flaky_detected: bool,
    pub(crate) raw_log_cas_hash: String,
    pub(crate) runner_backend: String,
    pub(crate) vm_boot_ms: u64,
    pub(crate) worker_id: Option<String>,
    pub(crate) l1_cache_hits: u64,
    pub(crate) blobs_fetched: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) advisory: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub(crate) queue_wait_ms: u64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub(crate) struct UntrackedTruncation {
    pub(crate) skipped_file_limit: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) skipped_oversized: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) skipped_total_budget: Vec<String>,
}

impl UntrackedTruncation {
    pub(crate) fn is_truncated(&self) -> bool {
        self.skipped_file_limit > 0
            || !self.skipped_oversized.is_empty()
            || !self.skipped_total_budget.is_empty()
    }

    pub(crate) fn summary_message(&self) -> String {
        let mut parts = Vec::new();
        if self.skipped_file_limit > 0 {
            parts.push(format!("{} over file-count cap", self.skipped_file_limit));
        }
        if !self.skipped_oversized.is_empty() {
            let sample = self
                .skipped_oversized
                .iter()
                .take(3)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            parts.push(format!(
                "{} oversized ({sample})",
                self.skipped_oversized.len()
            ));
        }
        if !self.skipped_total_budget.is_empty() {
            let sample = self
                .skipped_total_budget
                .iter()
                .take(3)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            parts.push(format!(
                "{} over total-byte cap ({sample})",
                self.skipped_total_budget.len()
            ));
        }
        format!(
            "untracked payload truncated ({}); pass --allow-truncated-untracked to submit a partial patch",
            parts.join("; ")
        )
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct JsonRunOutput {
    pub(crate) run_id: String,
    pub(crate) state: &'static str,
    pub(crate) virtual_tree_hash: String,
    pub(crate) patch_to_feedback_ms: u64,
    pub(crate) policy: Option<JsonPolicySummary>,
    pub(crate) steps: Vec<JsonStepSummary>,
    pub(crate) provenance_cas_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) provenance_bundle_cas_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) eval_verdicts: Vec<JsonEvalVerdict>,
    pub(crate) diagnostics_available: bool,
    pub(crate) inline_diagnostics: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) untracked_truncation: Option<UntrackedTruncation>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct JsonCancelOutput {
    pub(crate) run_id: String,
    pub(crate) cancelled: bool,
    pub(crate) state: &'static str,
    pub(crate) message: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct JsonStatusOutput {
    pub(crate) run_id: String,
    pub(crate) state: &'static str,
    pub(crate) patch_to_feedback_ms: u64,
    pub(crate) policy: Option<JsonPolicySummary>,
    pub(crate) steps: Vec<JsonStepSummary>,
    pub(crate) provenance_cas_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) provenance_bundle_cas_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) eval_verdicts: Vec<JsonEvalVerdict>,
    pub(crate) diagnostics_available: bool,
    pub(crate) inline_diagnostics: Vec<Value>,
}

pub(crate) fn run_state_str(state: i32) -> &'static str {
    match pb::RunState::try_from(state) {
        Ok(pb::RunState::Queued) => "QUEUED",
        Ok(pb::RunState::Running) => "RUNNING",
        Ok(pb::RunState::Passed) => "PASSED",
        Ok(pb::RunState::Failed) => "FAILED",
        Ok(pb::RunState::BlockedByPolicy) => "BLOCKED_BY_POLICY",
        Ok(pb::RunState::Cancelled) => "CANCELLED",
        Ok(pb::RunState::AdvisoryFailed) => "ADVISORY_FAILED",
        Ok(pb::RunState::Unspecified) | Err(_) => "UNSPECIFIED",
    }
}

pub(crate) fn cache_hit_str(hit: i32) -> &'static str {
    match pb::CacheHitKind::try_from(hit) {
        Ok(pb::CacheHitKind::CacheHitExactCas) => "EXACT_CAS",
        Ok(pb::CacheHitKind::CacheHitAstEarlyCutoff) => "AST_EARLY_CUTOFF",
        Ok(pb::CacheHitKind::CacheHitNone) | Err(_) => "NONE",
    }
}

pub(crate) fn normalize_policy_decision(raw: &str) -> &str {
    match raw {
        "HUMANREVIEWREQUIRED" => "HUMAN_REVIEW_REQUIRED",
        "AUTOMERGE" => "AUTO_MERGE",
        other => other,
    }
}

fn convert_policy(policy: &pb::PolicySummary) -> JsonPolicySummary {
    JsonPolicySummary {
        risk_level: policy.risk_level.clone(),
        decision: normalize_policy_decision(&policy.decision).to_string(),
        violations: policy.violations.clone(),
        blast_radius_score: policy.blast_radius_score,
        blast_radius_contributors: policy.blast_radius_contributors.clone(),
    }
}

fn convert_eval_verdict(v: &pb::EvalVerdictSummary) -> JsonEvalVerdict {
    JsonEvalVerdict {
        eval_id: v.eval_id.clone(),
        model: v.model.clone(),
        passed: v.passed,
        score: v.score,
        reasoning: v.reasoning.clone(),
    }
}

fn convert_step(step: &pb::StepSummary) -> JsonStepSummary {
    JsonStepSummary {
        step_id: step.step_id.clone(),
        state: run_state_str(step.state),
        cache_hit: cache_hit_str(step.cache_hit),
        duration_ms: step.duration_ms,
        exit_code: step.exit_code,
        flaky_detected: step.flaky_detected,
        raw_log_cas_hash: step.raw_log_cas_hash.clone(),
        runner_backend: step.runner_backend.clone(),
        vm_boot_ms: step.vm_boot_ms,
        worker_id: (!step.worker_id.is_empty()).then(|| step.worker_id.clone()),
        l1_cache_hits: step.l1_cache_hits,
        blobs_fetched: step.blobs_fetched,
        advisory: step.advisory,
        queue_wait_ms: step.queue_wait_ms,
    }
}

pub(crate) fn parse_inline_diagnostics(raw: &[String]) -> Vec<Value> {
    raw.iter()
        .map(|item| {
            serde_json::from_str::<Value>(item).unwrap_or_else(|_| Value::String(item.clone()))
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn format_run_json(resp: &pb::SubmitPatchResponse) -> Result<String> {
    format_run_json_with_truncation(resp, None)
}

fn build_json_run_output(
    resp: &pb::SubmitPatchResponse,
    truncation: Option<&UntrackedTruncation>,
) -> JsonRunOutput {
    let inline_diagnostics = parse_inline_diagnostics(&resp.distilled_diagnostics_json);
    JsonRunOutput {
        run_id: resp.run_id.clone(),
        state: run_state_str(resp.state),
        virtual_tree_hash: resp.virtual_tree_hash.clone(),
        patch_to_feedback_ms: resp.patch_to_feedback_ms,
        policy: resp.policy.as_ref().map(convert_policy),
        steps: resp.steps.iter().map(convert_step).collect(),
        provenance_cas_hash: resp.provenance_cas_hash.clone(),
        provenance_bundle_cas_hash: (!resp.provenance_bundle_cas_hash.is_empty())
            .then(|| resp.provenance_bundle_cas_hash.clone()),
        eval_verdicts: resp
            .eval_verdicts
            .iter()
            .map(convert_eval_verdict)
            .collect(),
        diagnostics_available: !inline_diagnostics.is_empty(),
        inline_diagnostics,
        untracked_truncation: truncation.filter(|t| t.is_truncated()).cloned(),
    }
}

pub(crate) fn format_run_json_with_truncation(
    resp: &pb::SubmitPatchResponse,
    truncation: Option<&UntrackedTruncation>,
) -> Result<String> {
    let out = build_json_run_output(resp, truncation);
    Ok(format!("{}\n", serde_json::to_string_pretty(&out)?))
}

pub(crate) fn format_run_ndjson_with_truncation(
    resp: &pb::SubmitPatchResponse,
    truncation: Option<&UntrackedTruncation>,
) -> Result<String> {
    let out = build_json_run_output(resp, truncation);
    Ok(format!("{}\n", serde_json::to_string(&out)?))
}

pub(crate) fn format_cancel_json(resp: &pb::CancelRunResponse) -> Result<String> {
    let out = JsonCancelOutput {
        run_id: resp.run_id.clone(),
        cancelled: resp.cancelled,
        state: run_state_str(resp.state),
        message: resp.message.clone(),
    };
    Ok(format!("{}\n", serde_json::to_string_pretty(&out)?))
}

pub(crate) fn format_cancel_summary(resp: &pb::CancelRunResponse) -> String {
    let verb = if resp.cancelled {
        "cancellation requested"
    } else {
        "not cancelled"
    };
    format!(
        "Run: {} | State: {} | {} ({})\n",
        resp.run_id,
        run_state_str(resp.state),
        verb,
        resp.message
    )
}

pub(crate) fn format_status_json(resp: &pb::GetRunStatusResponse) -> Result<String> {
    let inline_diagnostics = parse_inline_diagnostics(&resp.distilled_diagnostics_json);
    let out = JsonStatusOutput {
        run_id: resp.run_id.clone(),
        state: run_state_str(resp.state),
        patch_to_feedback_ms: resp.patch_to_feedback_ms,
        policy: resp.policy.as_ref().map(convert_policy),
        steps: resp.steps.iter().map(convert_step).collect(),
        provenance_cas_hash: resp.provenance_cas_hash.clone(),
        provenance_bundle_cas_hash: (!resp.provenance_bundle_cas_hash.is_empty())
            .then(|| resp.provenance_bundle_cas_hash.clone()),
        eval_verdicts: resp
            .eval_verdicts
            .iter()
            .map(convert_eval_verdict)
            .collect(),
        diagnostics_available: !inline_diagnostics.is_empty(),
        inline_diagnostics,
    };
    Ok(format!("{}\n", serde_json::to_string_pretty(&out)?))
}

pub(crate) fn write_policy_summary(out: &mut String, policy: Option<&pb::PolicySummary>) {
    if let Some(pol) = policy {
        let decision = normalize_policy_decision(&pol.decision);
        let violations = if pol.violations.is_empty() {
            "none".to_string()
        } else {
            pol.violations.join("; ")
        };
        let _ = writeln!(
            out,
            "Policy: risk={} decision={} blast_radius={:.2} violations={violations}",
            pol.risk_level, decision, pol.blast_radius_score
        );
        if !pol.blast_radius_contributors.is_empty() {
            let _ = writeln!(
                out,
                "  contributors: {}",
                pol.blast_radius_contributors.join(", ")
            );
        }
    }
}

fn write_provenance_and_evals(
    out: &mut String,
    bundle_hash: &str,
    eval_verdicts: &[pb::EvalVerdictSummary],
) {
    if !bundle_hash.is_empty() {
        let _ = writeln!(out, "Cosign Bundle: {bundle_hash}");
    }
    if !eval_verdicts.is_empty() {
        let passed = eval_verdicts.iter().filter(|v| v.passed).count();
        let _ = writeln!(out, "Evals: {passed}/{} passed", eval_verdicts.len());
        for v in eval_verdicts.iter().filter(|v| !v.passed) {
            let _ = writeln!(
                out,
                "  FAIL {} (model={} score={:.2}): {}",
                v.eval_id, v.model, v.score, v.reasoning
            );
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct DiagAstContext {
    #[serde(default)]
    pub(crate) enclosing_symbol: Option<String>,
    #[serde(default)]
    pub(crate) snippet: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct DiagCardItem {
    #[serde(default)]
    pub(crate) severity: String,
    #[serde(default)]
    pub(crate) code: Option<String>,
    #[serde(default)]
    pub(crate) file: Option<String>,
    #[serde(default)]
    pub(crate) line: Option<usize>,
    #[serde(default)]
    pub(crate) column: Option<usize>,
    #[serde(default)]
    pub(crate) symbol_signature: Option<String>,
    #[serde(default)]
    pub(crate) ast_context: Option<DiagAstContext>,
    #[serde(default)]
    pub(crate) message: String,
    #[serde(default)]
    pub(crate) clean_stack_trace: Vec<String>,
    #[serde(default)]
    pub(crate) hint: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct DiagBundle {
    #[serde(default)]
    pub(crate) step_id: String,
    #[serde(default)]
    pub(crate) diagnostics: Vec<DiagCardItem>,
    #[serde(default)]
    pub(crate) truncated_count: usize,
}

pub(crate) const MAX_DIAG_STACK_FRAMES: usize = 5;

pub(crate) fn format_diag_location(item: &DiagCardItem) -> String {
    let mut parts = Vec::new();
    if let Some(file) = item.file.as_deref().filter(|s| !s.is_empty()) {
        let mut loc = file.to_string();
        if let Some(line) = item.line {
            loc.push(':');
            loc.push_str(&line.to_string());
            if let Some(col) = item.column {
                loc.push(':');
                loc.push_str(&col.to_string());
            }
        }
        parts.push(loc);
    }
    if let Some(code) = item.code.as_deref().filter(|s| !s.is_empty()) {
        parts.push(format!("[{code}]"));
    }
    parts.join(" ")
}

pub(crate) fn try_parse_diag_bundle(raw: &str) -> Option<DiagBundle> {
    let val: Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;
    if !obj.get("diagnostics").is_some_and(Value::is_array) {
        return None;
    }
    serde_json::from_value(val).ok()
}

pub(crate) fn write_distilled_diagnostics(out: &mut String, diagnostics: &[String]) {
    if diagnostics.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nDistilled Diagnostics:");
    for (idx, dj) in diagnostics.iter().enumerate() {
        if idx > 0 {
            let _ = writeln!(out, "---");
        }
        let Some(bundle) = try_parse_diag_bundle(dj) else {
            let _ = writeln!(out, "{dj}");
            continue;
        };
        if !bundle.step_id.is_empty() {
            let _ = writeln!(out, "Step: {}", bundle.step_id);
        }
        if bundle.diagnostics.is_empty() && bundle.truncated_count == 0 {
            let _ = writeln!(out, "  (no diagnostic items)");
            continue;
        }
        for item in &bundle.diagnostics {
            let sev = if item.severity.trim().is_empty() {
                "ERROR".to_string()
            } else {
                item.severity.trim().to_ascii_uppercase()
            };
            let loc = format_diag_location(item);
            match (loc.is_empty(), item.message.is_empty()) {
                (false, false) => {
                    let _ = writeln!(out, "[{sev}] {loc} {}", item.message);
                }
                (false, true) => {
                    let _ = writeln!(out, "[{sev}] {loc}");
                }
                (true, false) => {
                    let _ = writeln!(out, "[{sev}] {}", item.message);
                }
                (true, true) => {
                    let _ = writeln!(out, "[{sev}] (empty diagnostic)");
                }
            }
            if let Some(ctx) = &item.ast_context {
                if let Some(sym) = ctx.enclosing_symbol.as_deref().filter(|s| !s.is_empty()) {
                    let _ = writeln!(out, "  in {sym}");
                }
                for snippet_line in ctx.snippet.lines() {
                    let _ = writeln!(out, "  │ {snippet_line}");
                }
            } else if let Some(sym) = item.symbol_signature.as_deref().filter(|s| !s.is_empty()) {
                let _ = writeln!(out, "  in {sym}");
            }
            for frame in item.clean_stack_trace.iter().take(MAX_DIAG_STACK_FRAMES) {
                let _ = writeln!(out, "  at {frame}");
            }
            if item.clean_stack_trace.len() > MAX_DIAG_STACK_FRAMES {
                let extra = item.clean_stack_trace.len() - MAX_DIAG_STACK_FRAMES;
                let _ = writeln!(out, "  ... (+{extra} frame(s))");
            }
            if let Some(hint) = item.hint.as_deref().filter(|s| !s.is_empty()) {
                let _ = writeln!(out, "  hint: {hint}");
            }
        }
        if bundle.truncated_count > 0 {
            let _ = writeln!(
                out,
                "... (+{} additional diagnostic(s) truncated)",
                bundle.truncated_count
            );
        }
    }
}

fn write_steps_summary(out: &mut String, steps: &[pb::StepSummary]) {
    let advisory_ids: Vec<&str> = steps
        .iter()
        .filter(|s| s.state == pb::RunState::AdvisoryFailed as i32)
        .map(|s| s.step_id.as_str())
        .collect();
    if !advisory_ids.is_empty() {
        let _ = writeln!(
            out,
            "Advisory warnings: {} non-blocking step(s) failed ({})",
            advisory_ids.len(),
            advisory_ids.join(", ")
        );
    }
    for s in steps {
        let advisory_tag = if s.advisory { " [advisory]" } else { "" };
        let _ = writeln!(
            out,
            "  - {:<16} {}{advisory_tag} | cache={} | {} ms | exit={}",
            s.step_id,
            run_state_str(s.state),
            cache_hit_str(s.cache_hit),
            s.duration_ms,
            s.exit_code
        );
    }
}

#[cfg(test)]
pub(crate) fn format_run_summary(resp: &pb::SubmitPatchResponse) -> String {
    format_run_summary_with_truncation(resp, None)
}

pub(crate) fn format_run_summary_with_truncation(
    resp: &pb::SubmitPatchResponse,
    truncation: Option<&UntrackedTruncation>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Sumex Run {} => {} ({} ms) | tree={}",
        resp.run_id,
        run_state_str(resp.state),
        resp.patch_to_feedback_ms,
        resp.virtual_tree_hash
    );
    if let Some(t) = truncation.filter(|t| t.is_truncated()) {
        let _ = writeln!(out, "Warning: {}", t.summary_message());
    }
    write_policy_summary(&mut out, resp.policy.as_ref());
    write_provenance_and_evals(
        &mut out,
        &resp.provenance_bundle_cas_hash,
        &resp.eval_verdicts,
    );
    write_steps_summary(&mut out, &resp.steps);
    write_distilled_diagnostics(&mut out, &resp.distilled_diagnostics_json);
    out
}

pub(crate) fn format_status_summary(resp: &pb::GetRunStatusResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Run: {} | State: {} | patch_to_feedback: {} ms",
        resp.run_id,
        run_state_str(resp.state),
        resp.patch_to_feedback_ms
    );
    write_policy_summary(&mut out, resp.policy.as_ref());
    write_provenance_and_evals(
        &mut out,
        &resp.provenance_bundle_cas_hash,
        &resp.eval_verdicts,
    );
    write_steps_summary(&mut out, &resp.steps);
    write_distilled_diagnostics(&mut out, &resp.distilled_diagnostics_json);
    out
}

#[cfg(test)]
pub(crate) fn print_run_summary(resp: &pb::SubmitPatchResponse) {
    print!("{}", format_run_summary(resp));
}

pub(crate) fn print_run_summary_with_truncation(
    resp: &pb::SubmitPatchResponse,
    truncation: Option<&UntrackedTruncation>,
) {
    print!("{}", format_run_summary_with_truncation(resp, truncation));
}

pub(crate) fn format_connect_error(
    server: &str,
    tls_opts: &CliGrpcTlsOptions,
    err: &anyhow::Error,
) -> anyhow::Error {
    let detail = format!("{err:#}");
    let lower = detail.to_ascii_lowercase();
    let has_tls_opts = tls_opts.ca_cert_path.is_some()
        || tls_opts.cert_path.is_some()
        || tls_opts.key_path.is_some()
        || tls_opts.domain_name.is_some();

    let hint = if lower.contains("connection refused")
        || lower.contains("os error 111")
        || lower.contains("tcp connect")
    {
        "hint: start the control plane with `sumex-server --repo-root . --runner overlay --data-dir .sumex-data`, verify `--server` / `SUMEX_SERVER` (gRPC default is http://127.0.0.1:50051; port 8080 serves HTTP/MCP), and run `sumex doctor`."
    } else if has_tls_opts
        || lower.contains("tls")
        || lower.contains("certificate")
        || lower.contains("handshake")
        || lower.contains("invalid peer certificate")
        || lower.contains("unknown issuer")
    {
        "hint: verify `--grpc-ca-cert`, `--grpc-tls-cert`, `--grpc-tls-key`, and `--grpc-tls-domain` SANs match the server certificate, or use `http://` for local plaintext dev servers."
    } else {
        "hint: verify the server hostname, port, and firewall rules, then run `sumex doctor` to diagnose connectivity."
    };

    anyhow::anyhow!("failed to connect to {server}: {detail}\n{hint}")
}

pub(crate) fn format_rpc_error(action: &str, server: &str, status: tonic::Status) -> anyhow::Error {
    let hint = match status.code() {
        tonic::Code::Unauthenticated => {
            "\nhint: pass `--token <TOKEN>` or export `SUMEX_AUTH_TOKEN` matching `sumex-server`."
        }
        tonic::Code::PermissionDenied => {
            "\nhint: verify bearer token permissions and client mTLS certificate identity."
        }
        tonic::Code::NotFound => {
            "\nhint: verify the requested run ID exists on this server (runs may have been pruned by GC)."
        }
        tonic::Code::ResourceExhausted => {
            "\nhint: server is at capacity (`--max-concurrent-runs`); retry shortly."
        }
        tonic::Code::Unavailable => {
            "\nhint: control plane became unreachable; verify `sumex-server` is running and run `sumex doctor`."
        }
        _ => "",
    };
    anyhow::anyhow!(
        "RPC {action} failed against {server} ({:?}): {}{hint}",
        status.code(),
        status.message()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sample_step(worker_id: &str) -> pb::StepSummary {
        pb::StepSummary {
            step_id: "check".into(),
            state: pb::RunState::Passed as i32,
            cache_hit: pb::CacheHitKind::CacheHitExactCas as i32,
            duration_ms: 12,
            exit_code: 0,
            flaky_detected: false,
            raw_log_cas_hash: "sha256:log1".into(),
            runner_backend: "overlay".into(),
            vm_boot_ms: 3,
            worker_id: worker_id.into(),
            l1_cache_hits: 2,
            blobs_fetched: 1,
            advisory: false,
            queue_wait_ms: 0,
        }
    }

    #[test]
    fn maps_states_cache_hits_and_decisions_canonically() {
        assert_eq!(run_state_str(pb::RunState::Queued as i32), "QUEUED");
        assert_eq!(run_state_str(pb::RunState::Running as i32), "RUNNING");
        assert_eq!(run_state_str(pb::RunState::Passed as i32), "PASSED");
        assert_eq!(run_state_str(pb::RunState::Failed as i32), "FAILED");
        assert_eq!(
            run_state_str(pb::RunState::BlockedByPolicy as i32),
            "BLOCKED_BY_POLICY"
        );
        assert_eq!(run_state_str(pb::RunState::Cancelled as i32), "CANCELLED");
        assert_eq!(
            run_state_str(pb::RunState::Unspecified as i32),
            "UNSPECIFIED"
        );
        assert_eq!(run_state_str(999), "UNSPECIFIED");

        assert_eq!(
            cache_hit_str(pb::CacheHitKind::CacheHitExactCas as i32),
            "EXACT_CAS"
        );
        assert_eq!(
            cache_hit_str(pb::CacheHitKind::CacheHitAstEarlyCutoff as i32),
            "AST_EARLY_CUTOFF"
        );
        assert_eq!(cache_hit_str(pb::CacheHitKind::CacheHitNone as i32), "NONE");
        assert_eq!(cache_hit_str(999), "NONE");

        assert_eq!(
            normalize_policy_decision("HUMANREVIEWREQUIRED"),
            "HUMAN_REVIEW_REQUIRED"
        );
        assert_eq!(normalize_policy_decision("AUTOMERGE"), "AUTO_MERGE");
        assert_eq!(normalize_policy_decision("BLOCK"), "BLOCK");
    }

    #[test]
    fn formats_json_matching_mcp_schema_and_handles_invalid_diagnostics() {
        let resp = pb::SubmitPatchResponse {
            run_id: "run_01J".into(),
            virtual_tree_hash: "sha256:tree".into(),
            state: pb::RunState::Passed as i32,
            policy: Some(pb::PolicySummary {
                risk_level: "MEDIUM".into(),
                decision: "HUMANREVIEWREQUIRED".into(),
                violations: vec!["touches .sumex/".into()],
                blast_radius_score: 0.65,
                blast_radius_contributors: vec![],
            }),
            accepted_at_unix_ms: 100,
            patch_to_feedback_ms: 42,
            steps: vec![sample_step("")],
            distilled_diagnostics_json: vec![
                r#"{"step_id":"check","error":"E0308"}"#.into(),
                "plain diagnostic line".into(),
            ],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };

        let raw_json = format_run_json(&resp).unwrap();
        assert!(raw_json.ends_with('\n'));
        let parsed: Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed["run_id"], "run_01J");
        assert_eq!(parsed["state"], "PASSED");
        assert_eq!(parsed["virtual_tree_hash"], "sha256:tree");
        assert_eq!(parsed["patch_to_feedback_ms"], 42);
        assert_eq!(parsed["policy"]["risk_level"], "MEDIUM");
        assert_eq!(parsed["policy"]["decision"], "HUMAN_REVIEW_REQUIRED");
        assert_eq!(parsed["policy"]["blast_radius_score"], 0.65);
        assert_eq!(parsed["policy"]["violations"][0], "touches .sumex/");
        assert_eq!(parsed["steps"][0]["state"], "PASSED");
        assert_eq!(parsed["steps"][0]["cache_hit"], "EXACT_CAS");
        assert!(parsed["steps"][0]["worker_id"].is_null());
        assert_eq!(parsed["diagnostics_available"], true);
        assert_eq!(parsed["inline_diagnostics"][0]["error"], "E0308");
        assert_eq!(parsed["inline_diagnostics"][1], "plain diagnostic line");

        let st_resp = pb::GetRunStatusResponse {
            run_id: "run_01J".into(),
            state: pb::RunState::Failed as i32,
            patch_to_feedback_ms: 88,
            steps: vec![sample_step("worker-1")],
            policy: None,
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        let st_json: Value = serde_json::from_str(&format_status_json(&st_resp).unwrap()).unwrap();
        assert_eq!(st_json["run_id"], "run_01J");
        assert_eq!(st_json["state"], "FAILED");
        assert_eq!(st_json["steps"][0]["worker_id"], "worker-1");
        assert_eq!(st_json["diagnostics_available"], false);
        assert_eq!(st_json["inline_diagnostics"].as_array().unwrap().len(), 0);
        assert!(st_json["policy"].is_null());
    }

    #[test]
    fn formats_plain_text_summaries_with_blast_radius_and_canonical_labels() {
        let resp = pb::SubmitPatchResponse {
            run_id: "run_txt".into(),
            virtual_tree_hash: "sha256:abc".into(),
            state: pb::RunState::BlockedByPolicy as i32,
            policy: Some(pb::PolicySummary {
                risk_level: "HIGH".into(),
                decision: "BLOCK".into(),
                violations: vec!["v1".into(), "v2".into()],
                blast_radius_score: 0.9,
                blast_radius_contributors: vec![],
            }),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 5,
            steps: vec![pb::StepSummary {
                cache_hit: pb::CacheHitKind::CacheHitAstEarlyCutoff as i32,
                ..sample_step("")
            }],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        let text = format_run_summary(&resp);
        assert!(text.contains("Sumex Run run_txt => BLOCKED_BY_POLICY (5 ms) | tree=sha256:abc"));
        assert!(
            text.contains("Policy: risk=HIGH decision=BLOCK blast_radius=0.90 violations=v1; v2")
        );
        assert!(text.contains("cache=AST_EARLY_CUTOFF"));

        let st = format_status_summary(&pb::GetRunStatusResponse {
            run_id: "run_st".into(),
            state: pb::RunState::Passed as i32,
            patch_to_feedback_ms: 9,
            steps: vec![sample_step("")],
            policy: Some(pb::PolicySummary {
                risk_level: "LOW".into(),
                decision: "AUTOMERGE".into(),
                violations: vec![],
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
            }),
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        });
        assert!(st.contains("Run: run_st | State: PASSED | patch_to_feedback: 9 ms"));
        assert!(
            st.contains("Policy: risk=LOW decision=AUTO_MERGE blast_radius=0.00 violations=none")
        );
        assert!(st.contains("cache=EXACT_CAS"));
    }

    #[test]
    fn formats_actionable_connect_and_rpc_errors() {
        let no_tls = CliGrpcTlsOptions::default();
        let refused = format_connect_error(
            "http://127.0.0.1:50051",
            &no_tls,
            &anyhow::anyhow!("tcp connect error: Connection refused (os error 111)"),
        )
        .to_string();
        assert!(refused.contains("failed to connect to http://127.0.0.1:50051"));
        assert!(refused.contains("sumex-server"));
        assert!(refused.contains("sumex doctor"));

        let tls_opts = CliGrpcTlsOptions {
            ca_cert_path: Some(PathBuf::from("ca.pem")),
            ..Default::default()
        };
        let tls_err = format_connect_error(
            "https://ci.example:50051",
            &tls_opts,
            &anyhow::anyhow!("invalid peer certificate: UnknownIssuer"),
        )
        .to_string();
        assert!(tls_err.contains("--grpc-ca-cert"));
        assert!(tls_err.contains("--grpc-tls-domain"));

        let dns_err = format_connect_error(
            "http://bad.invalid:50051",
            &no_tls,
            &anyhow::anyhow!("dns lookup timed out"),
        )
        .to_string();
        assert!(dns_err.contains("hostname, port, and firewall"));
        assert!(dns_err.contains("sumex doctor"));

        assert!(
            format_rpc_error(
                "submit_patch",
                "http://127.0.0.1:50051",
                tonic::Status::unauthenticated("missing token"),
            )
            .to_string()
            .contains("SUMEX_AUTH_TOKEN")
        );
        assert!(
            format_rpc_error(
                "get_run_status",
                "http://127.0.0.1:50051",
                tonic::Status::permission_denied("denied"),
            )
            .to_string()
            .contains("mTLS")
        );
        assert!(
            format_rpc_error(
                "get_run_status",
                "http://127.0.0.1:50051",
                tonic::Status::not_found("missing"),
            )
            .to_string()
            .contains("GC")
        );
        assert!(
            format_rpc_error(
                "submit_patch",
                "http://127.0.0.1:50051",
                tonic::Status::resource_exhausted("busy"),
            )
            .to_string()
            .contains("--max-concurrent-runs")
        );
        assert!(
            format_rpc_error(
                "submit_patch",
                "http://127.0.0.1:50051",
                tonic::Status::unavailable("down"),
            )
            .to_string()
            .contains("sumex doctor")
        );
    }

    #[test]
    fn wave_d1_formats_contributors_bundle_and_eval_verdicts() {
        let verdicts = vec![
            pb::EvalVerdictSummary {
                eval_id: "eval-a".into(),
                model: "m1".into(),
                passed: true,
                score: 0.9,
                reasoning: "ok".into(),
            },
            pb::EvalVerdictSummary {
                eval_id: "eval-b".into(),
                model: "m2".into(),
                passed: false,
                score: 0.2,
                reasoning: "nope".into(),
            },
        ];
        let pol = pb::PolicySummary {
            risk_level: "MEDIUM".into(),
            decision: "HUMAN_REVIEW_REQUIRED".into(),
            violations: vec![],
            blast_radius_score: 0.55,
            blast_radius_contributors: vec![
                "deploy/chart.yaml (sensitive prefix 'deploy/')".into(),
            ],
        };
        let run_resp = pb::SubmitPatchResponse {
            run_id: "r-d1".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: pb::RunState::Passed as i32,
            policy: Some(pol.clone()),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 10,
            steps: vec![],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: "sha256:bundle".into(),
            eval_verdicts: verdicts.clone(),
        };
        let run_json: Value = serde_json::from_str(&format_run_json(&run_resp).unwrap()).unwrap();
        assert_eq!(run_json["provenance_cas_hash"], "sha256:prov");
        assert_eq!(run_json["provenance_bundle_cas_hash"], "sha256:bundle");
        assert_eq!(
            run_json["policy"]["blast_radius_contributors"][0],
            "deploy/chart.yaml (sensitive prefix 'deploy/')"
        );
        assert_eq!(run_json["eval_verdicts"].as_array().unwrap().len(), 2);
        assert_eq!(run_json["eval_verdicts"][0]["eval_id"], "eval-a");
        assert_eq!(run_json["eval_verdicts"][1]["passed"], false);

        let run_txt = format_run_summary(&run_resp);
        assert!(
            run_txt.contains("contributors: deploy/chart.yaml (sensitive prefix 'deploy/')"),
            "{run_txt}"
        );
        assert!(
            run_txt.contains("Cosign Bundle: sha256:bundle"),
            "{run_txt}"
        );
        assert!(run_txt.contains("Evals: 1/2 passed"), "{run_txt}");
        assert!(
            run_txt.contains("FAIL eval-b (model=m2 score=0.20): nope"),
            "{run_txt}"
        );
        assert!(!run_txt.contains("FAIL eval-a"), "{run_txt}");

        let st_resp = pb::GetRunStatusResponse {
            run_id: "r-d1".into(),
            state: pb::RunState::Passed as i32,
            patch_to_feedback_ms: 10,
            steps: vec![],
            policy: Some(pol),
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: "sha256:bundle".into(),
            eval_verdicts: verdicts,
        };
        let st_json: Value = serde_json::from_str(&format_status_json(&st_resp).unwrap()).unwrap();
        assert_eq!(st_json["provenance_bundle_cas_hash"], "sha256:bundle");
        assert_eq!(st_json["eval_verdicts"].as_array().unwrap().len(), 2);
        let st_txt = format_status_summary(&st_resp);
        assert!(st_txt.contains("Cosign Bundle: sha256:bundle"), "{st_txt}");
        assert!(st_txt.contains("Evals: 1/2 passed"), "{st_txt}");
        assert!(
            st_txt.contains("FAIL eval-b (model=m2 score=0.20): nope"),
            "{st_txt}"
        );
        assert!(!st_txt.contains("FAIL eval-a"), "{st_txt}");

        let empty_resp = pb::SubmitPatchResponse {
            run_id: "r-empty".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: pb::RunState::Passed as i32,
            policy: None,
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 1,
            steps: vec![],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        let empty_json: Value =
            serde_json::from_str(&format_run_json(&empty_resp).unwrap()).unwrap();
        assert!(empty_json.get("provenance_bundle_cas_hash").is_none());
        assert!(empty_json.get("eval_verdicts").is_none());
        let empty_txt = format_run_summary(&empty_resp);
        assert!(!empty_txt.contains("Cosign Bundle:"), "{empty_txt}");
        assert!(!empty_txt.contains("Evals:"), "{empty_txt}");
    }

    #[test]
    fn issue_301_formats_cancel_json_and_summary() {
        let active = pb::CancelRunResponse {
            run_id: "run_123".into(),
            cancelled: true,
            state: pb::RunState::Cancelled as i32,
            message: "cancellation requested for active run".into(),
        };
        let active_json: Value =
            serde_json::from_str(&format_cancel_json(&active).unwrap()).unwrap();
        assert_eq!(active_json["run_id"], "run_123");
        assert_eq!(active_json["cancelled"], true);
        assert_eq!(active_json["state"], "CANCELLED");
        assert_eq!(
            active_json["message"],
            "cancellation requested for active run"
        );
        let active_txt = format_cancel_summary(&active);
        assert!(active_txt.contains("run_123"), "{active_txt}");
        assert!(active_txt.contains("CANCELLED"), "{active_txt}");
        assert!(
            active_txt.contains("cancellation requested"),
            "{active_txt}"
        );

        let finished = pb::CancelRunResponse {
            run_id: "run_456".into(),
            cancelled: false,
            state: pb::RunState::Passed as i32,
            message: "run is not active".into(),
        };
        let fin_json: Value =
            serde_json::from_str(&format_cancel_json(&finished).unwrap()).unwrap();
        assert_eq!(fin_json["cancelled"], false);
        assert_eq!(fin_json["state"], "PASSED");
        let fin_txt = format_cancel_summary(&finished);
        assert!(fin_txt.contains("run_456"), "{fin_txt}");
        assert!(fin_txt.contains("PASSED"), "{fin_txt}");
        assert!(fin_txt.contains("not cancelled"), "{fin_txt}");
    }

    #[test]
    fn issue_337_formats_advisory_steps_in_json_and_text_summaries() {
        assert_eq!(
            run_state_str(pb::RunState::AdvisoryFailed as i32),
            "ADVISORY_FAILED"
        );
        let mut adv_step = sample_step("");
        adv_step.step_id = "mut-adv".into();
        adv_step.state = pb::RunState::AdvisoryFailed as i32;
        adv_step.exit_code = 2;
        adv_step.advisory = true;

        let mut req_step = sample_step("");
        req_step.step_id = "unit".into();
        req_step.state = pb::RunState::Passed as i32;
        req_step.advisory = false;

        let resp = pb::SubmitPatchResponse {
            run_id: "r-adv".into(),
            virtual_tree_hash: "tree".into(),
            state: pb::RunState::Passed as i32,
            patch_to_feedback_ms: 55,
            steps: vec![req_step.clone(), adv_step.clone()],
            provenance_cas_hash: "sha256:p".into(),
            ..Default::default()
        };
        let parsed: Value = serde_json::from_str(&format_run_json(&resp).unwrap()).unwrap();
        assert!(parsed["steps"][0].get("advisory").is_none());
        assert_eq!(parsed["steps"][1]["state"], "ADVISORY_FAILED");
        assert_eq!(parsed["steps"][1]["advisory"], true);

        let txt = format_run_summary(&resp);
        assert!(
            txt.contains("Advisory warnings: 1 non-blocking step(s) failed (mut-adv)"),
            "{txt}"
        );
        assert!(txt.contains("ADVISORY_FAILED [advisory]"), "{txt}");
        assert!(!txt.contains("unit             PASSED [advisory]"), "{txt}");

        let status = pb::GetRunStatusResponse {
            run_id: "r-adv".into(),
            state: pb::RunState::Passed as i32,
            patch_to_feedback_ms: 55,
            steps: vec![req_step, adv_step],
            provenance_cas_hash: "sha256:p".into(),
            ..Default::default()
        };
        let st_txt = format_status_summary(&status);
        assert!(
            st_txt.contains("Advisory warnings: 1 non-blocking step(s) failed (mut-adv)"),
            "{st_txt}"
        );
        assert!(st_txt.contains("ADVISORY_FAILED [advisory]"), "{st_txt}");
    }

    #[test]
    fn issue_372_serializes_nonzero_queue_wait_ms_and_omits_zero() {
        assert!(is_zero_u64(&0));
        assert!(!is_zero_u64(&1));
        let mut zero_step = sample_step("w1");
        zero_step.queue_wait_ms = 0;
        let mut waited_step = sample_step("w2");
        waited_step.step_id = "waited".into();
        waited_step.queue_wait_ms = 420;
        let resp = pb::SubmitPatchResponse {
            run_id: "r-wait".into(),
            virtual_tree_hash: "tree".into(),
            state: pb::RunState::Passed as i32,
            patch_to_feedback_ms: 500,
            steps: vec![zero_step, waited_step],
            provenance_cas_hash: "sha256:p".into(),
            ..Default::default()
        };
        let parsed: Value = serde_json::from_str(&format_run_json(&resp).unwrap()).unwrap();
        assert!(parsed["steps"][0].get("queue_wait_ms").is_none());
        assert_eq!(parsed["steps"][1]["queue_wait_ms"], 420);
    }

    #[test]
    fn issue_410_write_distilled_diagnostics_renders_readable_cards_and_raw_fallback() {
        let bundle = serde_json::json!({
            "step_id": "test-unit",
            "diagnostics": [
                {
                    "severity": "error",
                    "code": "E0308",
                    "file": "src/lib.rs",
                    "line": 12,
                    "column": 5,
                    "symbol_signature": "compute",
                    "ast_context": {
                        "enclosing_symbol": "fn compute()",
                        "snippet": "  12 |     let x: u32 = \"a\";"
                    },
                    "message": "mismatched types",
                    "clean_stack_trace": ["f1", "f2", "f3", "f4", "f5", "f6", "f7"],
                    "hint": "convert string to u32"
                }
            ],
            "truncated_count": 2
        })
        .to_string();
        let mut out = String::new();
        write_distilled_diagnostics(&mut out, &[bundle, "{\"error\":\"E0001\"}".into()]);
        assert!(out.contains("Step: test-unit"), "{out}");
        assert!(
            out.contains("[ERROR] src/lib.rs:12:5 [E0308] mismatched types"),
            "{out}"
        );
        assert!(out.contains("  in fn compute()"), "{out}");
        assert!(out.contains("  │   12 |     let x: u32 = \"a\";"), "{out}");
        assert!(out.contains("  at f5"), "{out}");
        assert!(!out.contains("  at f6"), "{out}");
        assert!(out.contains("  ... (+2 frame(s))"), "{out}");
        assert!(out.contains("  hint: convert string to u32"), "{out}");
        assert!(
            out.contains("... (+2 additional diagnostic(s) truncated)"),
            "{out}"
        );
        assert!(out.contains("---\n{\"error\":\"E0001\"}"), "{out}");
    }

    #[test]
    fn issue_457_format_run_ndjson_emits_single_compact_line_matching_pretty_json() {
        let resp = pb::SubmitPatchResponse {
            run_id: "run_ndjson".into(),
            virtual_tree_hash: "sha256:ndjson".into(),
            state: pb::RunState::Failed as i32,
            policy: Some(pb::PolicySummary {
                risk_level: "LOW".into(),
                decision: "AUTO_MERGE".into(),
                violations: vec![],
                blast_radius_score: 0.1,
                blast_radius_contributors: vec![],
            }),
            accepted_at_unix_ms: 100,
            patch_to_feedback_ms: 17,
            steps: vec![sample_step("w1")],
            distilled_diagnostics_json: vec![r#"{"msg":"line1\nline2"}"#.into()],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        let trunc = UntrackedTruncation {
            skipped_file_limit: 2,
            skipped_oversized: vec!["big.bin".into()],
            skipped_total_budget: vec![],
        };

        let pretty = format_run_json_with_truncation(&resp, Some(&trunc)).unwrap();
        let ndjson = format_run_ndjson_with_truncation(&resp, Some(&trunc)).unwrap();

        assert!(pretty.lines().count() > 1);
        assert!(ndjson.ends_with('\n'));
        let line = ndjson.trim_end_matches('\n');
        assert!(
            !line.contains('\n'),
            "expected single-line NDJSON: {ndjson}"
        );
        assert!(line.starts_with('{') && line.ends_with('}'));

        let pretty_val: Value = serde_json::from_str(&pretty).unwrap();
        let ndjson_val: Value = serde_json::from_str(line).unwrap();
        assert_eq!(ndjson_val, pretty_val);

        let no_trunc = format_run_ndjson_with_truncation(&resp, None).unwrap();
        let no_trunc_val: Value = serde_json::from_str(no_trunc.trim_end_matches('\n')).unwrap();
        assert!(no_trunc_val.get("untracked_truncation").is_none());
    }
}
