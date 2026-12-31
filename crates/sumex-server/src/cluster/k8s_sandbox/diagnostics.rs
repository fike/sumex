// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(in crate::cluster) fn is_non_empty_json_value(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => m.values().any(is_non_empty_json_value),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

pub(in crate::cluster) fn is_claim_status_reconciled(doc: &Value) -> bool {
    doc.get("status").is_some_and(is_non_empty_json_value)
}

pub(in crate::cluster) const POD_OOM_INSPECT_TIMEOUT: Duration = Duration::from_secs(2);
pub(in crate::cluster) const POD_OOM_RECHECK_DELAY: Duration = Duration::from_millis(150);

pub(in crate::cluster) struct ExecuteRpcError {
    pub(in crate::cluster) err: RunnerError,
    pub(in crate::cluster) fatal_pod_loss: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cluster) struct PodOomDiagnostic {
    pub(in crate::cluster) container: String,
    pub(in crate::cluster) reason: String,
    pub(in crate::cluster) exit_code: Option<i64>,
    pub(in crate::cluster) memory_limit: Option<String>,
    pub(in crate::cluster) from_last_state: bool,
}

pub(in crate::cluster) fn pod_container_memory_limit(
    doc: &Value,
    container_name: &str,
) -> Option<String> {
    let find_in = |ptr: &str| {
        doc.pointer(ptr).and_then(|v| v.as_array()).and_then(|arr| {
            arr.iter()
                .find(|c| c.get("name").and_then(|n| n.as_str()) == Some(container_name))
                .and_then(|c| c.pointer("/resources/limits/memory"))
                .and_then(|m| m.as_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
    };
    find_in("/spec/containers")
        .or_else(|| find_in("/spec/initContainers"))
        .or_else(|| {
            doc.pointer("/spec/containers/0/resources/limits/memory")
                .and_then(|m| m.as_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
}

pub(in crate::cluster) fn detect_pod_oom_killed(doc: &Value) -> Option<PodOomDiagnostic> {
    for ptr in ["/status/containerStatuses", "/status/initContainerStatuses"] {
        let Some(statuses) = doc.pointer(ptr).and_then(|v| v.as_array()) else {
            continue;
        };
        for st in statuses {
            let name = st
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            for (term_ptr, from_last_state) in [
                ("/state/terminated", false),
                ("/lastState/terminated", true),
            ] {
                let Some(term) = st.pointer(term_ptr) else {
                    continue;
                };
                let reason = term.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                let exit_code = term.get("exitCode").and_then(|v| v.as_i64());
                if reason.eq_ignore_ascii_case("OOMKilled") || exit_code == Some(137) {
                    return Some(PodOomDiagnostic {
                        memory_limit: pod_container_memory_limit(doc, &name),
                        container: name,
                        reason: if reason.is_empty() {
                            "OOMKilled".to_string()
                        } else {
                            reason.to_string()
                        },
                        exit_code,
                        from_last_state,
                    });
                }
            }
        }
    }
    if doc.pointer("/status/phase").and_then(|v| v.as_str()) == Some("Failed") {
        let reason = doc
            .pointer("/status/reason")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let msg_lower = doc
            .pointer("/status/message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if reason.eq_ignore_ascii_case("OOMKilled")
            || msg_lower.contains("oom")
            || msg_lower.contains("out of memory")
        {
            return Some(PodOomDiagnostic {
                container: "pod".to_string(),
                reason: "OOMKilled".to_string(),
                exit_code: Some(137),
                memory_limit: pod_container_memory_limit(doc, ""),
                from_last_state: false,
            });
        }
    }
    None
}

pub(in crate::cluster) fn is_fatal_pod_loss_status(status: &tonic::Status) -> bool {
    if status.code() == tonic::Code::Unavailable {
        return true;
    }
    let lower = status.message().to_ascii_lowercase();
    [
        "oomkilled",
        "http2 error",
        "error reading a body",
        "connection closed",
        "broken pipe",
        "connection reset",
        "transport error",
        "h2 protocol error",
        "unexpected eof",
        "channel closed",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

pub(in crate::cluster) fn detect_terminal_claim_failure(doc: &Value) -> Option<String> {
    if doc.pointer("/status/phase").and_then(|v| v.as_str()) == Some("Failed") {
        let reason = doc
            .pointer("/status/reason")
            .and_then(|v| v.as_str())
            .unwrap_or("Failed");
        let message = doc
            .pointer("/status/message")
            .and_then(|v| v.as_str())
            .unwrap_or("phase Failed");
        return Some(format!("{reason}: {message}"));
    }
    let conds = doc.pointer("/status/conditions")?.as_array()?;
    for cond in conds {
        if cond.get("status").and_then(|v| v.as_str()) != Some("False") {
            continue;
        }
        let reason = cond.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        let message = cond.get("message").and_then(|v| v.as_str()).unwrap_or("");
        let reason_lower = reason.to_ascii_lowercase();
        let msg_lower = message.to_ascii_lowercase();
        let terminal_reason = matches!(
            reason_lower.as_str(),
            "unschedulable"
                | "podunschedulable"
                | "invalidruntimeclass"
                | "runtimeclassnotfound"
                | "sandboxtemplatenotfound"
                | "warmpoolnotfound"
                | "failedcreate"
                | "createcontainerconfigerror"
                | "invalidimagename"
                | "errimageneverpull"
        );
        let terminal_msg = [
            "unschedulable",
            "runtimeclass",
            "runtime class",
            "nodes are available",
            "insufficient cpu",
            "insufficient memory",
        ]
        .iter()
        .any(|marker| msg_lower.contains(marker));
        if terminal_reason || terminal_msg {
            let label = if reason.is_empty() {
                "SchedulingFailed"
            } else {
                reason
            };
            return Some(format!("{label}: {message}"));
        }
    }
    None
}
