// SPDX-License-Identifier: Apache-2.0

use sumex_core::CasError;
use sumex_distill::DistillError;
use sumex_runner::RunnerError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RunnerErrorCategory {
    PoolBUnavailable,
    QueueTimeout,
    WorkerTimeoutOrTransport,
    PipelineOrGit,
}

pub(super) fn error_header_line(err_text: &str) -> &str {
    err_text
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(str::trim)
        .unwrap_or(err_text)
}

pub(super) fn extract_timed_out_step_id(err_text: &str) -> Option<&str> {
    let header = error_header_line(err_text);
    let (_, rest) = header.split_once("step '")?;
    let (step_id, after) = rest.split_once("' timed out after ")?;
    if step_id.is_empty() || !after.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(step_id)
}

pub(super) fn classify_runner_anyhow_error(err: &anyhow::Error) -> RunnerErrorCategory {
    for cause in err.chain() {
        if let Some(runner_err) = cause.downcast_ref::<RunnerError>() {
            return match runner_err {
                RunnerError::PoolQueueTimedOut { .. }
                | RunnerError::ConcurrencyQueueTimedOut(_) => RunnerErrorCategory::QueueTimeout,
                RunnerError::PoolBUnavailable(_) => RunnerErrorCategory::PoolBUnavailable,
                RunnerError::TimedOut { .. } => RunnerErrorCategory::WorkerTimeoutOrTransport,
                _ => classify_runner_error(&format!("{err:#}")),
            };
        }
        if cause.downcast_ref::<CasError>().is_some()
            || cause.downcast_ref::<DistillError>().is_some()
        {
            return RunnerErrorCategory::PipelineOrGit;
        }
    }
    classify_runner_error(&format!("{err:#}"))
}

#[cfg(test)]
pub(super) fn is_non_retryable_step_timeout_error(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(runner_err) = cause.downcast_ref::<RunnerError>() {
            return matches!(runner_err, RunnerError::TimedOut { .. });
        }
    }
    is_non_retryable_step_timeout(&format!("{err:#}"))
}

pub(super) fn classify_runner_error(err_text: &str) -> RunnerErrorCategory {
    let lower = error_header_line(err_text).to_ascii_lowercase();
    if [
        "concurrency group",
        "step queued in pool",
        "step queue full",
        "queue wait",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        return RunnerErrorCategory::QueueTimeout;
    }
    if is_non_retryable_step_timeout(&lower)
        || ((lower.contains("exceeded grpc rpc timeout") || lower.contains("timeout expired"))
            && !lower.contains("sandboxclaim")
            && !lower.contains("did not become ready"))
    {
        return RunnerErrorCategory::WorkerTimeoutOrTransport;
    }
    if [
        "sandboxclaim",
        "agent-sandbox",
        "warmpool",
        "podip",
        "pool b",
        "pool_b",
        "kata",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        return RunnerErrorCategory::PoolBUnavailable;
    }
    if [
        "timed out after",
        "timeout expired",
        "exceeded grpc rpc timeout",
        "connect worker",
        "remote runner error",
        "0 healthy workers",
        "draining",
        "grpc",
        "broken pipe",
        "connection refused",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        return RunnerErrorCategory::WorkerTimeoutOrTransport;
    }
    RunnerErrorCategory::PipelineOrGit
}

pub(super) fn runner_error_metric_pool(
    category: RunnerErrorCategory,
    err_text: &str,
) -> &'static str {
    let header_lower = error_header_line(err_text).to_ascii_lowercase();
    match category {
        RunnerErrorCategory::PoolBUnavailable => "pool_b",
        RunnerErrorCategory::QueueTimeout => "queue",
        RunnerErrorCategory::WorkerTimeoutOrTransport => {
            if header_lower.contains("pool_b") {
                "pool_b"
            } else {
                "pool_a"
            }
        }
        RunnerErrorCategory::PipelineOrGit => "control_plane",
    }
}

pub(super) fn is_non_retryable_step_timeout(err_text: &str) -> bool {
    let lower = error_header_line(err_text).to_ascii_lowercase();
    lower.contains("timed out after")
        && !lower.contains("step queued in")
        && !lower.contains("concurrency group")
        && !lower.contains("did not become ready")
}

pub(super) fn is_non_retryable_pool_b_oom(err_text: &str) -> bool {
    let lower = error_header_line(err_text).to_ascii_lowercase();
    lower.contains("oomkilled")
        && (lower.contains("pool_b") || lower.contains("pool b") || lower.contains("kata"))
}

pub(super) fn is_non_retryable_runner_error(err_text: &str) -> bool {
    is_non_retryable_step_timeout(err_text) || is_non_retryable_pool_b_oom(err_text)
}

pub(super) fn runner_error_remediation_hint_for_error(
    category: RunnerErrorCategory,
    err_text: &str,
) -> &'static str {
    if is_non_retryable_pool_b_oom(err_text) {
        return "> Pool B Kata microVM hit its host cgroup memory limit (`OOMKilled` / exit `137`). Automatic retries were suppressed to avoid repeating the same OOM crash. Raise `kataPool.resources.limits.memory`, ensure `RuntimeClass.overhead.podFixed.memory` is `>= 512Mi–1Gi` under `sandbox_cgroup_only = true`, and account for any memory-backed `emptyDir` (`medium: Memory`) volumes — this failure is **not** a `.sumex/pipeline.ts` syntax error.";
    }
    if category == RunnerErrorCategory::WorkerTimeoutOrTransport
        && is_non_retryable_step_timeout(err_text)
    {
        if err_text.contains("--- partial output (tail) ---") {
            return "> Step execution exceeded its configured timeout (not a `SandboxClaim` provisioning failure). Inspect the partial stdout/stderr above for hangs (such as offline Pool B network fetches like `cargo deny` updating `advisory-db`), check worker CPU/I/O saturation, or adjust `resources.timeout_ms` — this failure is **not** a `.sumex/pipeline.ts` syntax error.";
        }
        return "> Step execution exceeded its configured timeout with no stdout/stderr captured before termination (not a `SandboxClaim` provisioning failure). Non-TTY output may have been buffered or the command may have stalled silently on a network/TLS fetch (such as `cargo deny` updating `advisory-db`) or lock contention — check worker CPU/I/O saturation, Git/HTTP timeouts, or adjust `resources.timeout_ms` — this failure is **not** a `.sumex/pipeline.ts` syntax error.";
    }
    runner_error_remediation_hint(category)
}

pub(super) fn runner_error_remediation_hint(category: RunnerErrorCategory) -> &'static str {
    match category {
        RunnerErrorCategory::PoolBUnavailable => {
            "> Pool B ephemeral sandbox infrastructure was unavailable or failed to become Ready (`SandboxClaim` / `agent-sandbox-controller`). Check cluster control-plane health, `SandboxWarmPool` capacity, and disk pressure — this failure is **not** a `.sumex/pipeline.ts` syntax error."
        }
        RunnerErrorCategory::QueueTimeout => {
            "> This step waited beyond the configured concurrency or pool queue deadline due to runner capacity contention. Inspect active workers and `--concurrency-group-limit` / queue settings — this failure is **not** a `.sumex/pipeline.ts` syntax error."
        }
        RunnerErrorCategory::WorkerTimeoutOrTransport => {
            "> Remote worker execution timed out or encountered a transport/availability error. Check worker health, CPU/I/O saturation, and network connectivity between `sumex-server` and `sumex-worker` — this failure is **not** a `.sumex/pipeline.ts` syntax error."
        }
        RunnerErrorCategory::PipelineOrGit => {
            "> Verify that the repository contains a valid `.sumex/pipeline.ts`, that the PR commit is reachable from the Git mirror, and that there are no TypeScript or DAG syntax errors."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_307_classify_runner_anyhow_error_prefers_typed_variants() {
        // Wrap typed errors in a newline-terminated opaque outer context so the header-line
        // string fallback sees only "outer opaque wrapper" and returns PipelineOrGit, proving
        // each typed downcast arm is exercised.
        let pool_q = anyhow::Error::new(RunnerError::PoolQueueTimedOut {
            pool: "warm".into(),
            timeout_ms: 1000,
            active_workers: 1,
            queued_steps: 2,
        })
        .context("outer opaque wrapper\n");
        assert_eq!(
            classify_runner_error(&format!("{pool_q:#}")),
            RunnerErrorCategory::PipelineOrGit
        );
        assert_eq!(
            classify_runner_anyhow_error(&pool_q),
            RunnerErrorCategory::QueueTimeout
        );
        assert!(!is_non_retryable_step_timeout_error(&pool_q));

        let conc_q = anyhow::Error::new(RunnerError::ConcurrencyQueueTimedOut("group full".into()))
            .context("outer opaque wrapper\n");
        assert_eq!(
            classify_runner_error(&format!("{conc_q:#}")),
            RunnerErrorCategory::PipelineOrGit
        );
        assert_eq!(
            classify_runner_anyhow_error(&conc_q),
            RunnerErrorCategory::QueueTimeout
        );

        let pool_b = anyhow::Error::new(RunnerError::PoolBUnavailable("kata down".into()))
            .context("outer opaque wrapper\n");
        assert_eq!(
            classify_runner_error(&format!("{pool_b:#}")),
            RunnerErrorCategory::PipelineOrGit
        );
        assert_eq!(
            classify_runner_anyhow_error(&pool_b),
            RunnerErrorCategory::PoolBUnavailable
        );

        let timed_out = anyhow::Error::new(RunnerError::TimedOut {
            step: "test".into(),
            timeout_ms: 500,
            partial_output: String::new(),
        })
        .context("outer opaque wrapper\n");
        assert_eq!(
            classify_runner_error(&format!("{timed_out:#}")),
            RunnerErrorCategory::PipelineOrGit
        );
        assert_eq!(
            classify_runner_anyhow_error(&timed_out),
            RunnerErrorCategory::WorkerTimeoutOrTransport
        );
        assert!(is_non_retryable_step_timeout_error(&timed_out));

        let remote_fallback = anyhow::Error::new(RunnerError::Remote("connection refused".into()));
        assert_eq!(
            classify_runner_anyhow_error(&remote_fallback),
            RunnerErrorCategory::WorkerTimeoutOrTransport
        );

        let other_runner = anyhow::Error::new(RunnerError::EmptyCommand("x".into()));
        assert_eq!(
            classify_runner_anyhow_error(&other_runner),
            RunnerErrorCategory::PipelineOrGit
        );

        // Misleading Pool B outer header must still classify as PipelineOrGit for CasError/DistillError.
        let cas_err = anyhow::Error::new(CasError::MissingBlob {
            hash: "sha256:abc".into(),
        })
        .context("SandboxClaim did not become Ready");
        assert_eq!(
            classify_runner_anyhow_error(&cas_err),
            RunnerErrorCategory::PipelineOrGit
        );

        let distill_err = anyhow::Error::new(DistillError::MissingChoiceContent)
            .context("SandboxClaim did not become Ready");
        assert_eq!(
            classify_runner_anyhow_error(&distill_err),
            RunnerErrorCategory::PipelineOrGit
        );

        let plain = anyhow::anyhow!("SandboxClaim did not become Ready");
        assert_eq!(
            classify_runner_anyhow_error(&plain),
            RunnerErrorCategory::PoolBUnavailable
        );
        assert!(!is_non_retryable_step_timeout_error(&plain));
    }

    #[test]
    fn issue_485_step_timeout_remediation_hint_reflects_partial_output_presence() {
        let with_output = "pool_a worker 'w1': step 'deny' timed out after 120000ms\n--- partial output (tail) ---\nfetching";
        let without_output = "pool_a worker 'w1': step 'deny' timed out after 120000ms";
        let hint_with = runner_error_remediation_hint_for_error(
            RunnerErrorCategory::WorkerTimeoutOrTransport,
            with_output,
        );
        let hint_without = runner_error_remediation_hint_for_error(
            RunnerErrorCategory::WorkerTimeoutOrTransport,
            without_output,
        );
        assert!(
            hint_with.contains("Inspect the partial stdout/stderr above"),
            "{hint_with}"
        );
        assert!(
            !hint_without.contains("Inspect the partial stdout/stderr above"),
            "{hint_without}"
        );
        assert!(
            hint_without.contains("no stdout/stderr captured"),
            "{hint_without}"
        );
        assert!(hint_without.contains("Git/HTTP timeouts"), "{hint_without}");
        // Must require BOTH WorkerTimeoutOrTransport AND is_non_retryable_step_timeout.
        let wrong_cat = runner_error_remediation_hint_for_error(
            RunnerErrorCategory::PipelineOrGit,
            without_output,
        );
        assert!(
            !wrong_cat.contains("no stdout/stderr captured"),
            "{wrong_cat}"
        );
        let non_timeout = runner_error_remediation_hint_for_error(
            RunnerErrorCategory::WorkerTimeoutOrTransport,
            "connection refused",
        );
        assert!(
            !non_timeout.contains("no stdout/stderr captured"),
            "{non_timeout}"
        );
    }
}
