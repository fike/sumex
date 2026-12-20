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
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct JsonRunOutput {
    pub(crate) run_id: String,
    pub(crate) state: &'static str,
    pub(crate) virtual_tree_hash: String,
    pub(crate) patch_to_feedback_ms: u64,
    pub(crate) policy: Option<JsonPolicySummary>,
    pub(crate) steps: Vec<JsonStepSummary>,
    pub(crate) diagnostics_available: bool,
    pub(crate) inline_diagnostics: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct JsonStatusOutput {
    pub(crate) run_id: String,
    pub(crate) state: &'static str,
    pub(crate) patch_to_feedback_ms: u64,
    pub(crate) policy: Option<JsonPolicySummary>,
    pub(crate) steps: Vec<JsonStepSummary>,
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
    }
}

pub(crate) fn parse_inline_diagnostics(raw: &[String]) -> Vec<Value> {
    raw.iter()
        .map(|item| {
            serde_json::from_str::<Value>(item).unwrap_or_else(|_| Value::String(item.clone()))
        })
        .collect()
}

pub(crate) fn format_run_json(resp: &pb::SubmitPatchResponse) -> Result<String> {
    let inline_diagnostics = parse_inline_diagnostics(&resp.distilled_diagnostics_json);
    let out = JsonRunOutput {
        run_id: resp.run_id.clone(),
        state: run_state_str(resp.state),
        virtual_tree_hash: resp.virtual_tree_hash.clone(),
        patch_to_feedback_ms: resp.patch_to_feedback_ms,
        policy: resp.policy.as_ref().map(convert_policy),
        steps: resp.steps.iter().map(convert_step).collect(),
        diagnostics_available: !inline_diagnostics.is_empty(),
        inline_diagnostics,
    };
    Ok(format!("{}\n", serde_json::to_string_pretty(&out)?))
}

pub(crate) fn format_status_json(resp: &pb::GetRunStatusResponse) -> Result<String> {
    let inline_diagnostics = parse_inline_diagnostics(&resp.distilled_diagnostics_json);
    let out = JsonStatusOutput {
        run_id: resp.run_id.clone(),
        state: run_state_str(resp.state),
        patch_to_feedback_ms: resp.patch_to_feedback_ms,
        policy: resp.policy.as_ref().map(convert_policy),
        steps: resp.steps.iter().map(convert_step).collect(),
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
    }
}

pub(crate) fn write_distilled_diagnostics(out: &mut String, diagnostics: &[String]) {
    for dj in diagnostics {
        let _ = writeln!(out, "\nDistilled Diagnostics:\n{dj}");
    }
}

pub(crate) fn format_run_summary(resp: &pb::SubmitPatchResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Sumex Run {} => {} ({} ms) | tree={}",
        resp.run_id,
        run_state_str(resp.state),
        resp.patch_to_feedback_ms,
        resp.virtual_tree_hash
    );
    write_policy_summary(&mut out, resp.policy.as_ref());
    for s in &resp.steps {
        let _ = writeln!(
            out,
            "  - {:<16} {} | cache={} | {} ms | exit={}",
            s.step_id,
            run_state_str(s.state),
            cache_hit_str(s.cache_hit),
            s.duration_ms,
            s.exit_code
        );
    }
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
    for s in &resp.steps {
        let _ = writeln!(
            out,
            "  - {:<16} {} | cache={} | {} ms | exit={}",
            s.step_id,
            run_state_str(s.state),
            cache_hit_str(s.cache_hit),
            s.duration_ms,
            s.exit_code
        );
    }
    write_distilled_diagnostics(&mut out, &resp.distilled_diagnostics_json);
    out
}

pub(crate) fn print_run_summary(resp: &pb::SubmitPatchResponse) {
    print!("{}", format_run_summary(resp));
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
            }),
            accepted_at_unix_ms: 100,
            patch_to_feedback_ms: 42,
            steps: vec![sample_step("")],
            distilled_diagnostics_json: vec![
                r#"{"step_id":"check","error":"E0308"}"#.into(),
                "plain diagnostic line".into(),
            ],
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
            }),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 5,
            steps: vec![pb::StepSummary {
                cache_hit: pb::CacheHitKind::CacheHitAstEarlyCutoff as i32,
                ..sample_step("")
            }],
            distilled_diagnostics_json: vec![],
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
            }),
            distilled_diagnostics_json: vec![],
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
}
