// SPDX-License-Identifier: Apache-2.0

use super::GitHubPoller;
use super::api::parse_next_link;
use super::git_mirror::{
    load_planned_steps_for_commit, load_planned_steps_from_ts, validate_repo_slug,
};
use super::sticky_comment::{STICKY_EVIDENCE_MARKER, StickyRunEntry, encode_sticky_head_tag};
use crate::engine::{PatchSubmission, TrustedExecutionOptions};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tracing::{info, warn};

const MAX_CHECK_RUN_PAGES: usize = 5;
pub(super) const DEFAULT_CHECK_RUN_RETRY_BASE_MS: u64 = 250;
const MAX_CHECK_RUN_WRITE_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CheckRunWriteError {
    DryRun,
    RateLimited,
    NotFound,
    Unauthorized,
    PermissionDenied,
    Transient(String),
    ClientError(String),
}

#[derive(Debug, Default)]
pub(super) struct StepChecksOutcome {
    pub(super) step_urls: HashMap<String, String>,
    pub(super) unresolved_checks: Vec<String>,
}

pub(super) fn classify_check_run_http_error(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: &str,
    sanitized_body: &str,
) -> CheckRunWriteError {
    if status == reqwest::StatusCode::NOT_FOUND {
        return CheckRunWriteError::NotFound;
    }
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return CheckRunWriteError::Unauthorized;
    }
    if super::api::is_rate_limit_response(status, headers, body) {
        return CheckRunWriteError::RateLimited;
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        return CheckRunWriteError::PermissionDenied;
    }
    if status.is_server_error() || status == reqwest::StatusCode::REQUEST_TIMEOUT {
        return CheckRunWriteError::Transient(format!("HTTP {status}: {sanitized_body}"));
    }
    CheckRunWriteError::ClientError(format!("HTTP {status}: {sanitized_body}"))
}

pub(super) fn should_retry_check_run_write(err: &CheckRunWriteError) -> bool {
    matches!(err, CheckRunWriteError::Transient(_))
}

pub(super) fn check_run_retry_delay_ms(base_ms: u64, attempt: u32) -> u64 {
    base_ms
        .saturating_mul(1u64 << attempt.saturating_sub(1).min(4))
        .min(2_000)
}

pub(super) fn check_terminal_delivery_status(
    dry_run: bool,
    had_check_run: bool,
    check_res: &Result<Option<String>>,
    status_res: &Result<()>,
    unresolved_checks: &[String],
) -> Result<()> {
    if dry_run {
        return Ok(());
    }
    if had_check_run && let Err(e) = check_res {
        anyhow::bail!("terminal Check Run delivery failed: {e:#}");
    }
    if !unresolved_checks.is_empty() {
        anyhow::bail!(
            "unresolved step Check Run delivery failure(s): {}",
            unresolved_checks.join(", ")
        );
    }
    if !had_check_run && let Err(e) = status_res {
        anyhow::bail!("terminal Commit Status delivery failed: {e:#}");
    }
    Ok(())
}

fn build_check_run_payload(
    check_name: &str,
    sha: Option<&str>,
    status: &str,
    conclusion: Option<&str>,
    details_url: Option<&str>,
    output: serde_json::Value,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "name": check_name,
        "status": status,
        "output": clamp_check_run_output(output),
    });
    if let Some(obj) = body.as_object_mut() {
        if let Some(head_sha) = sha {
            obj.insert(
                "head_sha".to_string(),
                serde_json::Value::String(head_sha.to_string()),
            );
        }
        if let Some(conc) = conclusion {
            obj.insert(
                "conclusion".to_string(),
                serde_json::Value::String(conc.to_string()),
            );
        }
        if let Some(durl) = details_url {
            obj.insert(
                "details_url".to_string(),
                serde_json::Value::String(durl.to_string()),
            );
        }
    }
    body
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExistingCheckRun {
    pub(super) id: u64,
    pub(super) html_url: Option<String>,
}

pub(super) fn extract_in_flight_check_runs(
    payload: &serde_json::Value,
    expected_app_id: Option<u64>,
    out: &mut HashMap<String, Vec<ExistingCheckRun>>,
) {
    let Some(items) = payload.get("check_runs").and_then(|v| v.as_array()) else {
        return;
    };
    for item in items {
        let Some(id) = item.get("id").and_then(|v| v.as_u64()) else {
            continue;
        };
        let Some(name) = item
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(status) = item.get("status").and_then(|v| v.as_str()) else {
            continue;
        };
        if !matches!(status, "queued" | "in_progress") {
            continue;
        }
        if let Some(expected) = expected_app_id
            && let Some(actual) = item
                .get("app")
                .and_then(|a| a.get("id"))
                .and_then(|v| v.as_u64())
            && actual != expected
        {
            continue;
        }
        let html_url = item
            .get("html_url")
            .and_then(|v| v.as_str())
            .map(String::from);
        let bucket = out.entry(name.to_string()).or_default();
        if !bucket.iter().any(|existing| existing.id == id) {
            bucket.push(ExistingCheckRun { id, html_url });
        }
    }
}

pub(super) fn order_existing_check_runs(map: &mut HashMap<String, Vec<ExistingCheckRun>>) {
    for entries in map.values_mut() {
        entries.sort_by_key(|a| std::cmp::Reverse(a.id));
    }
}

/// Converts distilled diagnostics into GitHub Checks API `output.annotations` (capped at 50 items).
pub fn build_check_run_annotations(
    diagnostics: &[sumex_distill::DistilledDiagnostics],
) -> Vec<serde_json::Value> {
    build_check_run_annotations_with_redactor(diagnostics, &|s| s.to_string())
}

/// Converts distilled diagnostics into GitHub Checks API `output.annotations` (capped at 50 items),
/// redacting `path`, `title`, and `message` fields through `redact`.
pub fn build_check_run_annotations_with_redactor(
    diagnostics: &[sumex_distill::DistilledDiagnostics],
    redact: &dyn Fn(&str) -> String,
) -> Vec<serde_json::Value> {
    let mut annotations = Vec::new();
    for report in diagnostics {
        for diag in &report.diagnostics {
            if annotations.len() >= 50 {
                return annotations;
            }
            let Some(file) = diag.file.as_deref() else {
                continue;
            };
            let Some(path) = normalize_annotation_path(file, report.workdir.as_deref()) else {
                continue;
            };
            let Some(line) = diag.line.filter(|&l| l > 0) else {
                continue;
            };
            let end_line = diag.end_line.unwrap_or(line).max(line);
            let annotation_level = match diag.severity.to_lowercase().as_str() {
                "warning" => "warning",
                "notice" | "info" | "note" | "none" => "notice",
                _ => "failure",
            };
            let title = format!(
                "{} — {}",
                report.step_id,
                diag.code.as_deref().unwrap_or("diagnostic")
            );
            let message = match &diag.hint {
                Some(hint) if !hint.trim().is_empty() => {
                    format!("{}\nHint: {}", diag.message, hint.trim())
                }
                _ => diag.message.clone(),
            };
            annotations.push(serde_json::json!({
                "path": redact(&path),
                "start_line": line,
                "end_line": end_line,
                "annotation_level": annotation_level,
                "title": truncate(&redact(&title), 250),
                "message": truncate(&redact(&message), 60000),
            }));
        }
    }
    annotations
}

use sumex_diff::has_windows_drive_prefix;

pub(super) fn clean_safe_rel_segments(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains("://")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || has_windows_drive_prefix(trimmed)
    {
        return None;
    }
    let mut segments = Vec::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg == ".." {
            return None;
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/"))
}

pub(super) fn normalize_annotation_path(raw: &str, workdir: Option<&str>) -> Option<String> {
    let p = raw.trim();
    if p.is_empty() || p.contains('\0') || p.contains("://") || p.starts_with('\\') {
        return None;
    }

    let rel_candidate = if let Some(rest) = p.strip_prefix("/tmp/") {
        let (subdir, rel) = rest.split_once('/')?;
        if subdir.is_empty() || subdir == "." || subdir == ".." || rel.starts_with('/') {
            return None;
        }
        rel
    } else if p.starts_with('/') {
        return None;
    } else {
        p
    };

    let mut clean_path = clean_safe_rel_segments(rel_candidate)?;
    if let Some(wd_raw) = workdir {
        let wd = wd_raw.trim();
        if !wd.is_empty() && wd != "." {
            let clean_wd = clean_safe_rel_segments(wd)?;
            if clean_path != clean_wd && !clean_path.starts_with(&format!("{clean_wd}/")) {
                clean_path = format!("{clean_wd}/{clean_path}");
            }
        }
    }
    Some(clean_path)
}

pub(super) struct CreateCheckRunParams<'a> {
    pub(super) repo: &'a str,
    pub(super) check_name: &'a str,
    pub(super) sha: &'a str,
    pub(super) status: &'a str,
    pub(super) conclusion: Option<&'a str>,
    pub(super) details_url: Option<&'a str>,
    pub(super) output: serde_json::Value,
}

pub(super) struct CompleteCheckRunParams<'a> {
    pub(super) repo: &'a str,
    pub(super) check_name: &'a str,
    pub(super) sha: &'a str,
    pub(super) check_run_id: Option<u64>,
    pub(super) conclusion: &'a str,
    pub(super) details_url: Option<&'a str>,
    pub(super) output: serde_json::Value,
}

pub(super) struct CheckRunPatch<'a> {
    pub(super) check_id: u64,
    pub(super) check_name: &'a str,
    pub(super) status: &'a str,
    pub(super) conclusion: Option<&'a str>,
    pub(super) details_url: Option<&'a str>,
    pub(super) output: serde_json::Value,
}

/// Strips ANSI CSI (`ESC[...` / C1 `0x9B`), OSC/DCS/APC/PM/SOS (`ESC]...` etc.), and 3-byte charset sequences,
/// bounding unterminated escapes so trailing log content is never swallowed. Normalizes CRLF to LF.
pub fn strip_ansi_codes(input: &str) -> String {
    let stripped = sumex_distill::strip_ansi(input);
    let mut out = String::with_capacity(stripped.len());
    let mut chars = stripped.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek().copied() != Some('\n') {
                out.push('\n');
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub(super) fn format_console_log_section(raw_clean_log: &str, max_bytes: usize) -> String {
    let line_count = raw_clean_log.lines().count().max(1);
    let byte_len = raw_clean_log.len();
    let display_text = if byte_len <= max_bytes {
        raw_clean_log.to_string()
    } else {
        let head_budget = (max_bytes / 4).max(256);
        let head_part = utf8_prefix(raw_clean_log, head_budget);
        let tail_budget = max_bytes.saturating_sub(head_part.len() + 140);
        let tail_part = truncate_tail_utf8(raw_clean_log, tail_budget);
        format!(
            "{head_part}\n\n... [truncated in the middle: total {byte_len} bytes / {line_count} lines — showing head and tail] ...\n\n{tail_part}"
        )
    };

    let fence = "`".repeat((longest_backtick_run(&display_text) + 1).max(3));
    format!(
        "<details open>\n<summary><strong>📜 Console Output ({line_count} lines, {byte_len} bytes)</strong></summary>\n\n{fence}console\n{display_text}\n{fence}\n\n</details>\n"
    )
}

pub(super) fn sanitize_untrusted_markdown(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '!' if chars.peek().copied() == Some('[') => {
                out.push_str("\\![");
                chars.next();
            }
            _ => out.push(ch),
        }
    }
    out
}

pub(super) fn append_diagnostics_markdown(
    md: &mut String,
    report: &sumex_distill::DistilledDiagnostics,
    indent: &str,
) -> bool {
    let mut showed = false;
    for d in report.diagnostics.iter().take(10) {
        showed = true;
        md.push_str(&format!(
            "{indent}- {}\n",
            format_diagnostic_bullet(d, report.workdir.as_deref())
        ));
        if let Some(hint) = &d.hint
            && !hint.trim().is_empty()
        {
            md.push_str(&format!(
                "{indent}  - *Hint:* {}\n",
                sanitize_untrusted_markdown(hint.trim())
            ));
        }
        if let Some(ctx) = &d.ast_context
            && !ctx.snippet.trim().is_empty()
        {
            let snippet = truncate(ctx.snippet.trim(), 600);
            md.push_str(&format!("\n{}\n", fenced_code_block("text", &snippet)));
        }
    }
    showed
}

pub(super) fn step_cache_hit_label(kind: i32) -> &'static str {
    match crate::engine::pb::CacheHitKind::try_from(kind) {
        Ok(crate::engine::pb::CacheHitKind::CacheHitExactCas) => "EXACT_CAS",
        Ok(crate::engine::pb::CacheHitKind::CacheHitAstEarlyCutoff) => "AST_EARLY_CUTOFF",
        _ => "NONE",
    }
}

pub(super) fn format_step_command_preview(spec: &sumex_core::StepSpec, max_len: usize) -> String {
    let cmds: Vec<String> = spec
        .effective_commands()
        .into_iter()
        .filter(|argv| !argv.is_empty())
        .map(|argv| argv.join(" "))
        .collect();
    if cmds.is_empty() {
        "-".to_string()
    } else {
        truncate(&cmds.join(" && "), max_len)
    }
}

#[cfg(test)]
pub(super) fn build_step_check_output(
    summary: &crate::engine::pb::StepSummary,
    spec: Option<&sumex_core::StepSpec>,
    diag_opt: Option<&sumex_distill::DistilledDiagnostics>,
    clean_log: &str,
) -> serde_json::Value {
    let default_vault = sumex_policy::SecretVault::new();
    build_step_check_output_with_redactor(summary, spec, diag_opt, clean_log, &|s| {
        default_vault.redact_str(s)
    })
}

pub(super) fn build_step_check_output_with_redactor(
    summary: &crate::engine::pb::StepSummary,
    spec: Option<&sumex_core::StepSpec>,
    diag_opt: Option<&sumex_distill::DistilledDiagnostics>,
    clean_log: &str,
    redact: &dyn Fn(&str) -> String,
) -> serde_json::Value {
    let passed = summary.state == crate::engine::pb::RunState::Passed as i32;
    let state_label = if passed { "PASSED" } else { "FAILED" };
    let cache_label = step_cache_hit_label(summary.cache_hit);
    let worker_label = if summary.worker_id.is_empty() {
        if summary.runner_backend.is_empty() {
            "local"
        } else {
            summary.runner_backend.as_str()
        }
    } else {
        summary.worker_id.as_str()
    };

    let title = if passed {
        if cache_label != "NONE" {
            format!("Passed — {cache_label} ({} ms)", summary.duration_ms)
        } else {
            format!("Passed in {} ms ({worker_label})", summary.duration_ms)
        }
    } else if let Some(msg) = diag_opt.and_then(format_first_diag_summary) {
        truncate(&redact(&msg), 240)
    } else {
        format!(
            "Failed (exit {}) in {} ms ({worker_label})",
            summary.exit_code, summary.duration_ms
        )
    };

    let step_label = spec
        .and_then(|s| s.name.as_deref())
        .map(|n| format!("`{}` ({})", summary.step_id, redact(n)))
        .unwrap_or_else(|| format!("`{}`", summary.step_id));
    let cmd_line = spec
        .map(|s| redact(&format_step_command_preview(s, 300)))
        .unwrap_or_else(|| "-".to_string());
    let status_badge = if passed {
        format!("✅ `PASSED` (exit `{}`)", summary.exit_code)
    } else {
        format!("❌ `{state_label}` (exit `{}`)", summary.exit_code)
    };
    let duration_col = if summary.vm_boot_ms > 0 {
        format!(
            "`{} ms` (VM boot `{} ms`)",
            summary.duration_ms, summary.vm_boot_ms
        )
    } else {
        format!("`{} ms`", summary.duration_ms)
    };
    let cache_col = if summary.l1_cache_hits > 0 || summary.blobs_fetched > 0 {
        format!(
            "`{cache_label}` (L1 hits: `{}`, fetched: `{}`)",
            summary.l1_cache_hits, summary.blobs_fetched
        )
    } else {
        format!("`{cache_label}`")
    };

    let summary_md = format!(
        "| Field | Value |\n\
         | :--- | :--- |\n\
         | **Step** | {step_label} |\n\
         | **Command** | `{cmd_line}` |\n\
         | **Status** | {status_badge} |\n\
         | **Duration** | {duration_col} |\n\
         | **Cache** | {cache_col} |\n\
         | **Runner / Worker** | `{}` / `{worker_label}` |\n\
         | **CAS Log SHA-256** | `{}` |\n",
        summary.runner_backend, summary.raw_log_cas_hash
    );

    let mut text_md = String::new();
    if let Some(report) = diag_opt
        && !report.diagnostics.is_empty()
    {
        let heading = if passed {
            "#### ⚠️ Distilled Findings\n\n"
        } else {
            "#### 🚨 Distilled Failure Cause\n\n"
        };
        text_md.push_str(heading);
        append_diagnostics_markdown(&mut text_md, report, "");
        text_md.push('\n');
    }
    text_md.push_str(&format_console_log_section(clean_log, 52_000));

    let mut out = serde_json::json!({
        "title": truncate(&title, 250),
        "summary": truncate(&summary_md, 60000),
        "text": truncate(&text_md, 60000),
    });
    if let Some(report) = diag_opt {
        let anns = build_check_run_annotations_with_redactor(std::slice::from_ref(report), redact);
        if !anns.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("annotations".to_string(), serde_json::Value::Array(anns));
        }
    }
    out
}

pub(super) fn longest_backtick_run(s: &str) -> usize {
    let mut longest = 0usize;
    let mut current = 0usize;
    for ch in s.chars() {
        if ch == '`' {
            current += 1;
            if current > longest {
                longest = current;
            }
        } else {
            current = 0;
        }
    }
    longest
}

pub(super) fn fenced_code_block(lang: &str, content: &str) -> String {
    let fence = "`".repeat((longest_backtick_run(content) + 1).max(3));
    format!("{fence}{lang}\n{content}\n{fence}")
}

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

pub(super) fn runner_error_remediation_hint_for_error(
    category: RunnerErrorCategory,
    err_text: &str,
) -> &'static str {
    if category == RunnerErrorCategory::WorkerTimeoutOrTransport
        && is_non_retryable_step_timeout(err_text)
    {
        return "> Step execution exceeded its configured timeout (not a `SandboxClaim` provisioning failure). Inspect the partial stdout/stderr above for hangs (such as offline Pool B network fetches like `cargo deny` updating `advisory-db`), check worker CPU/I/O saturation, or adjust `resources.timeout_ms` — this failure is **not** a `.sumex/pipeline.ts` syntax error.";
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

pub(super) fn should_ignore_step_queued(
    started_steps: &HashSet<String>,
    completed_steps: &HashSet<String>,
    step_id: &str,
) -> bool {
    started_steps.contains(step_id) || completed_steps.contains(step_id)
}

pub(super) fn build_runner_error_markdown_with_attempts(
    pr_number: u64,
    sha: &str,
    full_err: &str,
    attempt: u32,
    max_attempts: u32,
) -> String {
    let short_sha = utf8_prefix(sha, 12);
    let summary_line = full_err
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Runner error");
    let head_entry = StickyRunEntry {
        commit_sha: short_sha.to_string(),
        state: "RUNNER_ERROR".to_string(),
        policy: "-".to_string(),
        summary: truncate(summary_line, 140),
        duration: "-".to_string(),
        run_id: "-".to_string(),
    };
    let head_tag = encode_sticky_head_tag(&head_entry);
    let bounded_err = truncate(full_err, 48_000);
    let fenced_err = fenced_code_block("text", &bounded_err);
    let category = classify_runner_error(full_err);
    let hint = runner_error_remediation_hint_for_error(category, full_err);
    let circuit_note = if max_attempts > 0 && attempt >= max_attempts {
        format!(
            "\n\n> **Circuit Breaker Open:** Automatic retries are exhausted ({attempt}/{max_attempts}) for commit `{short_sha}`. Push a new commit to re-run CI after resolving the underlying issue."
        )
    } else if max_attempts > 0 && attempt > 0 {
        format!("\n\n- **Attempt:** `{attempt}/{max_attempts}`")
    } else {
        String::new()
    };
    format!(
        "{STICKY_EVIDENCE_MARKER}\n\
         {head_tag}\n\
         ### ❌ Sumex CI — PR #{pr_number} (`RUNNER_ERROR`)\n\n\
         - **Commit:** `{short_sha}`\n\n\
         #### 🚨 Root Cause\n\n\
         {fenced_err}\n\n\
         {hint}{circuit_note}\n"
    )
}

#[cfg(test)]
pub(super) fn build_runner_error_markdown(pr_number: u64, sha: &str, full_err: &str) -> String {
    build_runner_error_markdown_with_attempts(pr_number, sha, full_err, 0, 0)
}

pub(super) fn format_first_diag_summary(
    report: &sumex_distill::DistilledDiagnostics,
) -> Option<String> {
    let d = report.diagnostics.first()?;
    let code = d.code.as_deref().unwrap_or("ERR");
    let loc = match (&d.file, d.line) {
        (Some(f), Some(l)) => format!(" ({f}:{l})"),
        (Some(f), None) => format!(" ({f})"),
        _ => String::new(),
    };
    Some(format!("{code}: {}{loc}", d.message))
}

pub(super) fn first_diag_summary(res: &crate::engine::RunResult, step_id: &str) -> Option<String> {
    res.diagnostics
        .iter()
        .filter(|r| r.step_id == step_id)
        .find_map(format_first_diag_summary)
}

pub(super) fn build_overall_failure_desc(res: &crate::engine::RunResult) -> String {
    if res.state == "BLOCKED_BY_POLICY" && !res.policy.violations.is_empty() {
        return format!(
            "BLOCKED_BY_POLICY: {} ({}ms)",
            res.policy.violations.join(", "),
            res.patch_to_feedback_ms
        );
    }
    if let Some(fs) = res.steps.iter().find(|s| s.state != "PASSED") {
        if let Some(summary) = first_diag_summary(res, &fs.step_id) {
            return format!(
                "[{}] {summary} ({}ms)",
                fs.step_id, res.patch_to_feedback_ms
            );
        }
        return format!(
            "[{}] {} (exit {}, {}ms)",
            fs.step_id, fs.state, fs.exit_code, res.patch_to_feedback_ms
        );
    }
    format!("{} ({}ms)", res.state, res.patch_to_feedback_ms)
}

pub(super) fn build_step_failure_desc(
    res: &crate::engine::RunResult,
    step: &crate::engine::RunStepResult,
) -> String {
    if let Some(summary) = first_diag_summary(res, &step.step_id) {
        format!(
            "FAILED (exit {}, {}ms) — {summary}",
            step.exit_code, step.duration_ms
        )
    } else {
        format!(
            "{} (exit {}) in {}ms (cache: {})",
            step.state, step.exit_code, step.duration_ms, step.cache_hit
        )
    }
}

pub(super) fn format_diagnostic_bullet(
    d: &sumex_distill::DistilledDiagnostic,
    workdir: Option<&str>,
) -> String {
    let mut prefix = String::new();
    if let Some(raw_file) = &d.file
        && let Some(file) = normalize_annotation_path(raw_file, workdir)
    {
        prefix.push('`');
        prefix.push_str(&file);
        if let Some(line) = d.line {
            prefix.push_str(&format!(":{line}"));
            if let Some(col) = d.column {
                prefix.push_str(&format!(":{col}"));
            }
        }
        prefix.push_str("` ");
    }
    let code = d
        .code
        .as_deref()
        .map(|c| format!("[`{}`] ", super::sticky_comment::sanitize_code_cell(c)))
        .unwrap_or_default();
    format!("{prefix}{code}{}", sanitize_untrusted_markdown(&d.message))
}

pub(super) fn tail_non_empty_lines(raw: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(max_lines);
    lines.get(start..).unwrap_or_default().join("\n")
}

pub(super) fn truncate_tail_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let idx = s.ceil_char_boundary(s.len().saturating_sub(max_bytes));
    s.get(idx..).unwrap_or("")
}

pub(super) fn human_review_reason(res: &crate::engine::RunResult) -> String {
    if res.policy.violations.is_empty() {
        format!("{:?} risk", res.policy.risk_level)
    } else {
        res.policy.violations.join(", ")
    }
}

pub(super) fn short_slsa_digest(digest: &str) -> String {
    digest.chars().take(19).collect()
}

pub(super) fn check_run_verdict_for_run(
    res: &crate::engine::RunResult,
) -> (&'static str, String, String) {
    if res.state == "PASSED"
        && res.policy.decision == sumex_policy::PolicyDecision::HumanReviewRequired
    {
        let reason = human_review_reason(res);
        return (
            "success",
            format!(
                "Sumex CI — PASSED (Human review required, {} ms)",
                res.patch_to_feedback_ms
            ),
            format!(
                "Human review required ({reason}) | Blast Radius {:.2} | Run `{}` | SLSA `{}`",
                res.policy.blast_radius_score, res.run_id, res.provenance_cas_hash
            ),
        );
    }
    let conclusion =
        if res.state == "PASSED" && res.policy.decision != sumex_policy::PolicyDecision::Block {
            "success"
        } else {
            "failure"
        };
    (
        conclusion,
        format!("Sumex CI — {} ({} ms)", res.state, res.patch_to_feedback_ms),
        format!(
            "Blast Radius {:.2} | Run `{}` | SLSA `{}`",
            res.policy.blast_radius_score, res.run_id, res.provenance_cas_hash
        ),
    )
}

pub(super) fn commit_status_for_run(
    res: &crate::engine::RunResult,
    passed_prefix: &str,
) -> (&'static str, String) {
    if res.state == "PASSED" {
        let short_slsa = short_slsa_digest(&res.provenance_cas_hash);
        match res.policy.decision {
            sumex_policy::PolicyDecision::HumanReviewRequired => {
                let reason = human_review_reason(res);
                (
                    "success",
                    format!(
                        "{passed_prefix} in {}ms (Human review required: {reason}) | SLSA {short_slsa}",
                        res.patch_to_feedback_ms
                    ),
                )
            }
            sumex_policy::PolicyDecision::Block => ("failure", build_overall_failure_desc(res)),
            sumex_policy::PolicyDecision::Allow | sumex_policy::PolicyDecision::AutoMerge => (
                "success",
                format!(
                    "{passed_prefix} in {}ms ({:?}) | SLSA {short_slsa}",
                    res.patch_to_feedback_ms, res.policy.decision
                ),
            ),
        }
    } else {
        ("failure", build_overall_failure_desc(res))
    }
}

pub(super) fn blocked_policy_verdict(
    res: &crate::engine::RunResult,
) -> (&'static str, String, String) {
    let reason = if res.policy.violations.is_empty() {
        String::from("Blocked by policy")
    } else {
        format!("Blocked by policy ({})", res.policy.violations.join(", "))
    };
    (
        "failure",
        format!("Sumex Policy — BLOCKED ({:?} risk)", res.policy.risk_level),
        format!(
            "{reason} | Run `{}` | SLSA `{}`",
            res.run_id, res.provenance_cas_hash
        ),
    )
}

pub(super) fn policy_check_run_verdict(
    res: &crate::engine::RunResult,
) -> (&'static str, String, String) {
    if res.state == "BLOCKED_BY_POLICY" {
        return blocked_policy_verdict(res);
    }
    match res.policy.decision {
        sumex_policy::PolicyDecision::Block => blocked_policy_verdict(res),
        sumex_policy::PolicyDecision::HumanReviewRequired => {
            let reason = human_review_reason(res);
            (
                "action_required",
                format!(
                    "Sumex Policy — Human Review Required ({:?} risk)",
                    res.policy.risk_level
                ),
                format!(
                    "Human review required ({reason}) | Blast Radius {:.2} | Run `{}` | SLSA `{}`",
                    res.policy.blast_radius_score, res.run_id, res.provenance_cas_hash
                ),
            )
        }
        sumex_policy::PolicyDecision::Allow | sumex_policy::PolicyDecision::AutoMerge => (
            "success",
            format!(
                "Sumex Policy — {:?} ({:?} risk)",
                res.policy.decision, res.policy.risk_level
            ),
            format!(
                "Policy {:?} ({:?} risk) | Blast Radius {:.2} | Run `{}` | SLSA `{}`",
                res.policy.decision,
                res.policy.risk_level,
                res.policy.blast_radius_score,
                res.run_id,
                res.provenance_cas_hash
            ),
        ),
    }
}

pub(super) fn policy_commit_status_for_run(
    res: &crate::engine::RunResult,
) -> (&'static str, String) {
    if res.state == "BLOCKED_BY_POLICY" {
        return ("failure", build_overall_failure_desc(res));
    }
    let short_slsa = short_slsa_digest(&res.provenance_cas_hash);
    match res.policy.decision {
        sumex_policy::PolicyDecision::Block => ("failure", build_overall_failure_desc(res)),
        sumex_policy::PolicyDecision::HumanReviewRequired => {
            let reason = human_review_reason(res);
            (
                "pending",
                format!(
                    "Human review required: {reason} ({}ms) | SLSA {short_slsa}",
                    res.patch_to_feedback_ms
                ),
            )
        }
        sumex_policy::PolicyDecision::Allow | sumex_policy::PolicyDecision::AutoMerge => (
            "success",
            format!(
                "{:?} ({:?} risk, {}ms) | SLSA {short_slsa}",
                res.policy.decision, res.policy.risk_level, res.patch_to_feedback_ms
            ),
        ),
    }
}

pub(super) fn clamp_check_run_output(mut output: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = output.as_object_mut() {
        if let Some(val) = obj.get("title").and_then(|v| v.as_str()).map(String::from)
            && val.len() > 255
        {
            obj.insert(
                "title".to_string(),
                serde_json::Value::String(truncate(&val, 255)),
            );
        }
        for key in ["summary", "text"] {
            if let Some(val) = obj.get(key).and_then(|v| v.as_str()).map(String::from)
                && val.len() > 65535
            {
                obj.insert(
                    key.to_string(),
                    serde_json::Value::String(super::sticky_comment::compact_markdown_for_limit(
                        &val, 65535,
                    )),
                );
            }
        }
    }
    output
}

pub(super) fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    let end = s.floor_char_boundary(max_bytes);
    s.get(..end).unwrap_or("")
}

pub(super) fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        return s.to_string();
    }
    if max_len <= 3 {
        return s.chars().take(max_len).collect();
    }
    let limit = max_len.saturating_sub(3);
    format!("{}...", utf8_prefix(s, limit))
}

pub(super) struct RunnerErrorReport<'a> {
    pub(super) repo: &'a str,
    pub(super) pr_number: u64,
    pub(super) sha: &'a str,
    pub(super) check_run_id: Option<u64>,
    pub(super) err: &'a anyhow::Error,
    pub(super) active_token: Option<&'a str>,
    pub(super) attempt: u32,
    pub(super) max_attempts: u32,
}

impl GitHubPoller {
    pub(super) async fn report_runner_error(&self, report: RunnerErrorReport<'_>) {
        let full_err = self.sanitize_error(&format!("{:#}", report.err), report.active_token);
        let category = classify_runner_error(&full_err);
        let err_pool = runner_error_metric_pool(category, &full_err);
        let err_reason = match category {
            RunnerErrorCategory::PoolBUnavailable => "pool_b_unavailable",
            RunnerErrorCategory::QueueTimeout => "queue_timeout",
            RunnerErrorCategory::WorkerTimeoutOrTransport => "worker_timeout_or_transport",
            RunnerErrorCategory::PipelineOrGit => "pipeline_or_git",
        };
        self.engine
            .metrics
            .record_runner_error(err_pool, err_reason);
        let md = build_runner_error_markdown_with_attempts(
            report.pr_number,
            report.sha,
            &full_err,
            report.attempt,
            report.max_attempts,
        );
        let evidence_url = self
            .upsert_pr_evidence_comment(report.repo, report.pr_number, &md)
            .await
            .ok()
            .flatten();

        let exhausted = report.max_attempts > 0 && report.attempt >= report.max_attempts;
        let title = if exhausted {
            format!(
                "Sumex CI — Runner Error (PR #{}, retries exhausted {}/{})",
                report.pr_number, report.attempt, report.max_attempts
            )
        } else {
            format!("Sumex CI — Runner Error (PR #{})", report.pr_number)
        };
        let summary = if exhausted {
            format!(
                "Circuit breaker open after {}/{} failed attempts. {full_err}",
                report.attempt, report.max_attempts
            )
        } else {
            full_err.clone()
        };

        let _ = self
            .complete_check_run(
                report.repo,
                "Sumex CI (Checks API)",
                report.sha,
                report.check_run_id,
                "failure",
                serde_json::json!({
                    "title": truncate(&title, 255),
                    "summary": truncate(&summary, 500),
                    "text": truncate(&md, 60000),
                }),
            )
            .await;

        let status_prefix = if exhausted {
            "Sumex runner error (retries exhausted)"
        } else {
            "Sumex runner error"
        };
        let _ = self
            .post_commit_status(
                report.repo,
                report.sha,
                "Sumex CI",
                "error",
                &truncate(&format!("{status_prefix}: {full_err}"), 138),
                evidence_url.as_deref(),
            )
            .await;
    }

    pub(super) async fn post_run_commit_status(
        &self,
        repo: &str,
        sha: &str,
        context: &str,
        res: &crate::engine::RunResult,
        passed_prefix: &str,
        target_url: Option<&str>,
    ) -> Result<()> {
        let (gh_state, desc) = commit_status_for_run(res, passed_prefix);
        self.post_commit_status(
            repo,
            sha,
            context,
            gh_state,
            &truncate(&desc, 138),
            target_url,
        )
        .await
    }

    pub(super) async fn post_commit_status(
        &self,
        repo: &str,
        sha: &str,
        context: &str,
        state: &str,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<()> {
        let clamped_desc = truncate(description, 138);
        if self.config.dry_run_status {
            info!(
                repo = %repo,
                sha = %sha,
                context = %context,
                state = %state,
                description = %clamped_desc,
                target_url = ?target_url,
                "[dry-run] would post GitHub Commit Status"
            );
            return Ok(());
        }
        validate_repo_slug(repo)?;
        let rem_ms = self.rate_limit_remaining_ms().await;
        if rem_ms > 0 {
            anyhow::bail!("GitHub commit status skipped due to rate-limit backoff ({rem_ms} ms)");
        }

        let url = format!(
            "{}/repos/{}/statuses/{}",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            sha
        );
        let mut body = serde_json::json!({
            "state": state,
            "context": context,
            "description": clamped_desc,
        });
        if let Some(turl) = target_url
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert(
                "target_url".to_string(),
                serde_json::Value::String(turl.to_string()),
            );
        }

        let mut attempt: u32 = 0;
        let mut refreshed_401 = false;
        loop {
            let mut req = self
                .http_client()?
                .post(&url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .json(&body);
            let token = self.resolve_auth_token(repo).await.ok().flatten();
            if let Some(tok) = &token {
                req = req.bearer_auth(tok);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    attempt = attempt.saturating_add(1);
                    let sanitized = self.sanitize_error(&e.to_string(), token.as_deref());
                    warn!(repo = %repo, sha = %sha, context = %context, attempt, error = %sanitized, "GitHub commit status transport error");
                    if attempt < MAX_CHECK_RUN_WRITE_ATTEMPTS {
                        let delay = check_run_retry_delay_ms(self.check_run_retry_base_ms, attempt);
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        continue;
                    }
                    anyhow::bail!("failed to post GitHub commit status ({context}): {sanitized}");
                }
            };
            let status = resp.status();
            let headers = resp.headers().clone();
            if status.is_success() {
                self.record_rate_limit(status, &headers).await;
                return Ok(());
            }
            let raw_body =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(status, &headers, Some(&raw_body))
                .await;
            let sanitized = self.sanitize_error(&raw_body, token.as_deref());
            if status == reqwest::StatusCode::UNAUTHORIZED
                && self.config.app_auth.is_some()
                && !refreshed_401
            {
                refreshed_401 = true;
                self.invalidate_auth_token(repo).await;
                warn!(repo = %repo, sha = %sha, context = %context, "GitHub commit status got 401; refreshed token and retrying");
                continue;
            }
            attempt = attempt.saturating_add(1);
            let err = classify_check_run_http_error(status, &headers, &raw_body, &sanitized);
            warn!(repo = %repo, sha = %sha, context = %context, %status, attempt, body = %sanitized, "failed to post GitHub commit status");
            if should_retry_check_run_write(&err) && attempt < MAX_CHECK_RUN_WRITE_ATTEMPTS {
                let delay = check_run_retry_delay_ms(self.check_run_retry_base_ms, attempt);
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                continue;
            }
            anyhow::bail!("failed to post GitHub commit status ({context}): {err:?}");
        }
    }

    pub(super) async fn read_clean_cas_log(&self, cas_hash: &str) -> String {
        match self.engine.cas.get_blob(cas_hash).await {
            Ok(bytes) => {
                let raw = strip_ansi_codes(String::from_utf8_lossy(&bytes).trim());
                if raw.trim().is_empty() {
                    "(empty output — exit 0)".to_string()
                } else {
                    self.engine.redact_str(&raw)
                }
            }
            Err(_) => "(log not found in CAS)".to_string(),
        }
    }

    pub(super) async fn post_missing_step_commit_statuses(
        &self,
        repo: &str,
        sha: &str,
        res: &crate::engine::RunResult,
        step_check_urls: &HashMap<String, String>,
        fallback_url: Option<&str>,
    ) {
        for step in &res.steps {
            if step_check_urls.contains_key(&step.step_id) {
                continue;
            }
            let st_state = if step.state == "PASSED" {
                "success"
            } else {
                "failure"
            };
            let st_desc = if step.state == "PASSED" {
                format!(
                    "{} in {}ms (cache: {})",
                    step.state, step.duration_ms, step.cache_hit
                )
            } else {
                build_step_failure_desc(res, step)
            };
            let _ = self
                .post_commit_status(
                    repo,
                    sha,
                    &format!("Sumex CI / {}", step.step_id),
                    st_state,
                    &truncate(&st_desc, 138),
                    fallback_url,
                )
                .await;
        }
    }

    pub(super) fn details_url_for(
        &self,
        run_id: Option<&str>,
        step_id: Option<&str>,
    ) -> Option<String> {
        let base = self.details_base_url.as_ref()?;
        let rid = run_id?.trim();
        if rid.is_empty() {
            return None;
        }
        match step_id {
            Some(sid) => Some(format!("{base}/runs/{rid}#step-{sid}")),
            None => Some(format!("{base}/runs/{rid}")),
        }
    }

    async fn send_check_run_write(
        &self,
        repo: &str,
        method: reqwest::Method,
        url: &str,
        body: &serde_json::Value,
        context_label: &str,
    ) -> std::result::Result<serde_json::Value, CheckRunWriteError> {
        if self.config.dry_run_status {
            return Err(CheckRunWriteError::DryRun);
        }
        if let Err(e) = validate_repo_slug(repo) {
            return Err(CheckRunWriteError::ClientError(e.to_string()));
        }
        if self.rate_limit_remaining_ms().await > 0 {
            return Err(CheckRunWriteError::RateLimited);
        }
        let mut attempt: u32 = 0;
        let mut refreshed_401 = false;
        loop {
            let client = self
                .http_client()
                .map_err(|e| CheckRunWriteError::ClientError(e.to_string()))?;
            let mut req = client
                .request(method.clone(), url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .json(body);
            let token = self.resolve_auth_token(repo).await.ok().flatten();
            if let Some(ref tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    attempt = attempt.saturating_add(1);
                    let sanitized = self.sanitize_error(&e.to_string(), token.as_deref());
                    warn!(repo = %repo, %method, attempt, error = %sanitized, context = context_label, "GitHub Check Run write transport error");
                    if attempt < MAX_CHECK_RUN_WRITE_ATTEMPTS {
                        let delay = check_run_retry_delay_ms(self.check_run_retry_base_ms, attempt);
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        continue;
                    }
                    return Err(CheckRunWriteError::Transient(sanitized));
                }
            };
            let status = resp.status();
            let headers = resp.headers().clone();
            if status.is_success() {
                self.record_rate_limit(status, &headers).await;
                return crate::http_util::read_capped_json(
                    resp,
                    crate::http_util::MAX_API_RESPONSE_BYTES,
                )
                .await
                .map_err(|e| {
                    let sanitized = self.sanitize_error(&e.to_string(), token.as_deref());
                    warn!(repo = %repo, %method, %status, error = %sanitized, context = context_label, "GitHub Check Run response decode failed");
                    CheckRunWriteError::Transient(sanitized)
                });
            }
            let raw_body =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(status, &headers, Some(&raw_body))
                .await;
            let sanitized = self.sanitize_error(&raw_body, token.as_deref());
            if status == reqwest::StatusCode::UNAUTHORIZED
                && self.config.app_auth.is_some()
                && !refreshed_401
            {
                refreshed_401 = true;
                self.invalidate_auth_token(repo).await;
                warn!(repo = %repo, %method, context = context_label, "GitHub Check Run write got 401; refreshed token and retrying");
                continue;
            }
            attempt = attempt.saturating_add(1);
            let err = classify_check_run_http_error(status, &headers, &raw_body, &sanitized);
            warn!(repo = %repo, %method, %status, attempt, error = %sanitized, context = context_label, "GitHub Check Run write failed");
            if should_retry_check_run_write(&err) && attempt < MAX_CHECK_RUN_WRITE_ATTEMPTS {
                let delay = check_run_retry_delay_ms(self.check_run_retry_base_ms, attempt);
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                continue;
            }
            return Err(err);
        }
    }

    pub(super) async fn create_check_run_ext(
        &self,
        params: CreateCheckRunParams<'_>,
    ) -> std::result::Result<(u64, Option<String>), CheckRunWriteError> {
        let url = format!(
            "{}/repos/{}/check-runs",
            self.config.api_base_url.trim_end_matches('/'),
            params.repo
        );
        let body = build_check_run_payload(
            params.check_name,
            Some(params.sha),
            params.status,
            params.conclusion,
            params.details_url,
            params.output,
        );
        let val = self
            .send_check_run_write(
                params.repo,
                reqwest::Method::POST,
                &url,
                &body,
                params.check_name,
            )
            .await?;
        let id = val.get("id").and_then(|v| v.as_u64()).ok_or_else(|| {
            CheckRunWriteError::Transient("missing check run id in response".into())
        })?;
        let html_url = val
            .get("html_url")
            .and_then(|v| v.as_str())
            .map(String::from);
        Ok((id, html_url))
    }

    pub(super) async fn patch_check_run_ext(
        &self,
        repo: &str,
        patch: CheckRunPatch<'_>,
    ) -> std::result::Result<Option<String>, CheckRunWriteError> {
        let url = format!(
            "{}/repos/{}/check-runs/{}",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            patch.check_id
        );
        let body = build_check_run_payload(
            patch.check_name,
            None,
            patch.status,
            patch.conclusion,
            patch.details_url,
            patch.output,
        );
        let val = self
            .send_check_run_write(repo, reqwest::Method::PATCH, &url, &body, patch.check_name)
            .await?;
        Ok(val
            .get("html_url")
            .and_then(|u| u.as_str())
            .map(String::from))
    }

    pub(super) async fn list_in_flight_check_runs(
        &self,
        repo: &str,
        sha: &str,
    ) -> HashMap<String, Vec<ExistingCheckRun>> {
        let mut out = HashMap::new();
        if self.config.dry_run_status
            || validate_repo_slug(repo).is_err()
            || sumex_core::SafeGitRev::parse(sha).is_err()
            || self.rate_limit_remaining_ms().await > 0
        {
            return out;
        }
        let expected_app_id = self
            .config
            .app_auth
            .as_ref()
            .and_then(|a| a.app_id.parse::<u64>().ok());
        let mut visited = HashSet::new();
        let mut next_url = Some(format!(
            "{}/repos/{repo}/commits/{sha}/check-runs?per_page=100&filter=all",
            self.config.api_base_url.trim_end_matches('/')
        ));
        let token = self.resolve_auth_token(repo).await.ok().flatten();
        let Ok(client) = self.http_client() else {
            return out;
        };
        for _ in 0..MAX_CHECK_RUN_PAGES {
            let Some(url) = next_url.take() else {
                break;
            };
            if !visited.insert(url.clone()) {
                break;
            }
            let mut req = client
                .get(&url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(ref tok) = token {
                req = req.bearer_auth(tok);
            }
            let Ok(resp) = req.send().await else {
                break;
            };
            let status = resp.status();
            let headers = resp.headers().clone();
            self.record_rate_limit(status, &headers).await;
            if !status.is_success() {
                break;
            }
            let Ok(val) = crate::http_util::read_capped_json::<serde_json::Value>(
                resp,
                crate::http_util::MAX_API_RESPONSE_BYTES,
            )
            .await
            else {
                break;
            };
            extract_in_flight_check_runs(&val, expected_app_id, &mut out);
            next_url = parse_next_link(&headers, &self.config.api_base_url);
        }
        order_existing_check_runs(&mut out);
        out
    }

    async fn cancel_superseded_check_runs(
        &self,
        repo: &str,
        check_name: &str,
        superseded: &[ExistingCheckRun],
        title: &str,
        summary: &str,
    ) {
        let output = serde_json::json!({
            "title": truncate(title, 255),
            "summary": truncate(summary, 500),
        });
        for entry in superseded {
            let _ = self
                .patch_check_run_ext(
                    repo,
                    CheckRunPatch {
                        check_id: entry.id,
                        check_name,
                        status: "completed",
                        conclusion: Some("cancelled"),
                        details_url: None,
                        output: output.clone(),
                    },
                )
                .await;
        }
    }

    pub(super) async fn execute_with_live_step_checks(
        &self,
        repo: &str,
        sha: &str,
        check_prefix: &str,
        mirror_path: &Path,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
    ) -> (Result<crate::engine::RunResult>, StepChecksOutcome) {
        if !self.per_step_checks || self.config.dry_run_status {
            return (
                self.engine
                    .execute_patch_with_options(sub, options, None)
                    .await,
                StepChecksOutcome::default(),
            );
        }

        let planned_steps = if let Some(ref trusted_ts) = options.trusted_pipeline_ts {
            load_planned_steps_from_ts(trusted_ts, &sub.stages)
        } else if options.force_high_risk_isolation {
            // Untrusted PR without a base `.sumex/pipeline.ts`: never inspect head commit's pipeline.
            Vec::new()
        } else {
            load_planned_steps_for_commit(mirror_path, sha, &sub.stages).await
        };
        let spec_by_id: HashMap<String, sumex_core::StepSpec> = planned_steps
            .iter()
            .map(|s| (s.id.clone(), s.clone()))
            .collect();

        let mut existing = self.list_in_flight_check_runs(repo, sha).await;
        let mut step_checks: HashMap<String, (u64, Option<String>)> = HashMap::new();
        for (idx, spec) in planned_steps.iter().enumerate() {
            let check_name = format!("{check_prefix} / {}", spec.id);
            let cmd_preview = self
                .engine
                .redact_str(&format_step_command_preview(spec, 240));
            let output = serde_json::json!({
                "title": truncate(&format!("Queued — {}", spec.id), 255),
                "summary": format!("Waiting for upstream DAG waves...\n\n- **Command:** `{cmd_preview}`\n- **Stage:** `{}`", spec.stage.as_str()),
            });
            if let Some(entries) = existing.remove(&check_name)
                && let Some((newest, duplicates)) = entries.split_first()
            {
                self.cancel_superseded_check_runs(
                    repo,
                    &check_name,
                    duplicates,
                    "Cancelled — Superseded Duplicate Check Run",
                    "Superseded by a newer Sumex CI run on this commit.",
                )
                .await;
                match self
                    .patch_check_run_ext(
                        repo,
                        CheckRunPatch {
                            check_id: newest.id,
                            check_name: &check_name,
                            status: "queued",
                            conclusion: None,
                            details_url: None,
                            output: output.clone(),
                        },
                    )
                    .await
                {
                    Ok(maybe_url) => {
                        step_checks.insert(
                            spec.id.clone(),
                            (newest.id, maybe_url.or_else(|| newest.html_url.clone())),
                        );
                        continue;
                    }
                    Err(CheckRunWriteError::NotFound) => {}
                    Err(err) => {
                        warn!(repo = %repo, sha = %sha, check_id = newest.id, %check_name, ?err, "reusing existing step Check Run after transient PATCH failure to avoid duplicate");
                        step_checks.insert(spec.id.clone(), (newest.id, newest.html_url.clone()));
                        continue;
                    }
                }
            }
            match self
                .create_check_run_ext(CreateCheckRunParams {
                    repo,
                    check_name: &check_name,
                    sha,
                    status: "queued",
                    conclusion: None,
                    details_url: None,
                    output,
                })
                .await
            {
                Ok((id, url)) => {
                    step_checks.insert(spec.id.clone(), (id, url));
                }
                Err(_) if idx == 0 => {
                    // Token lacks Checks API write permission (or transient error); fall back cleanly.
                    return (
                        self.engine
                            .execute_patch_with_options(sub, options, None)
                            .await,
                        StepChecksOutcome::default(),
                    );
                }
                Err(_) => {}
            }
        }
        let step_prefix = format!("{check_prefix} / ");
        for (orphan_name, orphan_entries) in existing {
            if orphan_name.starts_with(&step_prefix) {
                self.cancel_superseded_check_runs(
                    repo,
                    &orphan_name,
                    &orphan_entries,
                    "Cancelled — Orphaned Check Run",
                    "Step is no longer part of the active pipeline for this commit.",
                )
                .await;
            }
        }

        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<crate::engine::pb::RunEvent>(
            crate::engine::RUN_EVENT_CHANNEL_CAPACITY,
        );
        let mut run_id: Option<String> = None;
        let mut step_diags: HashMap<String, sumex_distill::DistilledDiagnostics> = HashMap::new();
        let mut started_steps: HashSet<String> = HashSet::new();
        let mut completed_steps: HashSet<String> = HashSet::new();
        let mut step_urls: HashMap<String, String> = HashMap::new();

        let consume_events = async {
            while let Some(ev) = ev_rx.recv().await {
                if !ev.run_id.is_empty() {
                    run_id = Some(ev.run_id.clone());
                }
                match ev.payload {
                    Some(crate::engine::pb::run_event::Payload::StepQueued(queued)) => {
                        if should_ignore_step_queued(
                            &started_steps,
                            &completed_steps,
                            &queued.step_id,
                        ) {
                            continue;
                        }
                        if let Some((check_id, _)) = step_checks.get(&queued.step_id) {
                            let check_name = format!("{check_prefix} / {}", queued.step_id);
                            let cmd_line = spec_by_id
                                .get(&queued.step_id)
                                .map(|s| {
                                    self.engine.redact_str(&format_step_command_preview(s, 240))
                                })
                                .unwrap_or_else(|| "-".to_string());
                            let output = serde_json::json!({
                                "title": truncate(
                                    &format!(
                                        "Queued — {} ({} #{})",
                                        queued.step_id, queued.concurrency_group, queued.queue_position
                                    ),
                                    255
                                ),
                                "summary": format!(
                                    "{}\n\n- **Concurrency Group:** `{}`\n- **Queue Position:** `#{}`\n- **Command:** `{cmd_line}`",
                                    queued.reason, queued.concurrency_group, queued.queue_position
                                ),
                            });
                            let durl =
                                self.details_url_for(run_id.as_deref(), Some(&queued.step_id));
                            let _ = self
                                .patch_check_run_ext(
                                    repo,
                                    CheckRunPatch {
                                        check_id: *check_id,
                                        check_name: &check_name,
                                        status: "queued",
                                        conclusion: None,
                                        details_url: durl.as_deref(),
                                        output,
                                    },
                                )
                                .await;
                        }
                    }
                    Some(crate::engine::pb::run_event::Payload::StepStarted(started)) => {
                        started_steps.insert(started.step_id.clone());
                        if let Some((check_id, _)) = step_checks.get(&started.step_id) {
                            let check_name = format!("{check_prefix} / {}", started.step_id);
                            let cmd_line = spec_by_id
                                .get(&started.step_id)
                                .map(|s| {
                                    self.engine.redact_str(&format_step_command_preview(s, 240))
                                })
                                .unwrap_or_else(|| "-".to_string());
                            let output = serde_json::json!({
                                "title": truncate(&format!("Running on {}...", started.runner_backend), 255),
                                "summary": format!("Executing `{}` on `{}`...\n\n- **Command:** `{cmd_line}`", started.step_id, started.runner_backend),
                            });
                            let durl =
                                self.details_url_for(run_id.as_deref(), Some(&started.step_id));
                            let _ = self
                                .patch_check_run_ext(
                                    repo,
                                    CheckRunPatch {
                                        check_id: *check_id,
                                        check_name: &check_name,
                                        status: "in_progress",
                                        conclusion: None,
                                        details_url: durl.as_deref(),
                                        output,
                                    },
                                )
                                .await;
                        }
                    }
                    Some(crate::engine::pb::run_event::Payload::DiagnosticsReady(diag_ev)) => {
                        if let Ok(parsed) = serde_json::from_str::<
                            sumex_distill::DistilledDiagnostics,
                        >(&diag_ev.distilled_json)
                        {
                            step_diags.insert(diag_ev.step_id, parsed);
                        }
                    }
                    Some(crate::engine::pb::run_event::Payload::StepFinished(fin)) => {
                        let Some(summary) = fin.summary else {
                            continue;
                        };
                        let sid = summary.step_id.clone();
                        let check_name = format!("{check_prefix} / {sid}");
                        let clean_log = self.read_clean_cas_log(&summary.raw_log_cas_hash).await;
                        let diag_opt = step_diags.get(&sid);
                        let spec_opt = spec_by_id.get(&sid);
                        let output = build_step_check_output_with_redactor(
                            &summary,
                            spec_opt,
                            diag_opt,
                            &clean_log,
                            &|s| self.engine.redact_str(s),
                        );
                        let conclusion =
                            if summary.state == crate::engine::pb::RunState::Passed as i32 {
                                "success"
                            } else {
                                "failure"
                            };
                        let durl = self.details_url_for(run_id.as_deref(), Some(&sid));

                        if let Some((check_id, prev_url)) = step_checks.get(&sid) {
                            match self
                                .patch_check_run_ext(
                                    repo,
                                    CheckRunPatch {
                                        check_id: *check_id,
                                        check_name: &check_name,
                                        status: "completed",
                                        conclusion: Some(conclusion),
                                        details_url: durl.as_deref(),
                                        output: output.clone(),
                                    },
                                )
                                .await
                            {
                                Ok(maybe_url) => {
                                    step_urls.insert(
                                        sid.clone(),
                                        maybe_url.or_else(|| prev_url.clone()).unwrap_or_default(),
                                    );
                                    completed_steps.insert(sid);
                                }
                                Err(CheckRunWriteError::NotFound) => {
                                    if let Ok((_, maybe_url)) = self
                                        .create_check_run_ext(CreateCheckRunParams {
                                            repo,
                                            check_name: &check_name,
                                            sha,
                                            status: "completed",
                                            conclusion: Some(conclusion),
                                            details_url: durl.as_deref(),
                                            output,
                                        })
                                        .await
                                    {
                                        step_urls
                                            .insert(sid.clone(), maybe_url.unwrap_or_default());
                                        completed_steps.insert(sid);
                                    }
                                }
                                Err(_) => {}
                            }
                        } else if let Ok((_, maybe_url)) = self
                            .create_check_run_ext(CreateCheckRunParams {
                                repo,
                                check_name: &check_name,
                                sha,
                                status: "completed",
                                conclusion: Some(conclusion),
                                details_url: durl.as_deref(),
                                output,
                            })
                            .await
                        {
                            // Fallback creation when pipeline changed dynamically on commit
                            step_urls.insert(sid.clone(), maybe_url.unwrap_or_default());
                            completed_steps.insert(sid);
                        }
                    }
                    _ => {}
                }
            }
        };

        let (run_res, ()) = tokio::join!(
            self.engine
                .execute_patch_with_options(sub, options, Some(ev_tx)),
            consume_events
        );

        let finished_steps_by_id: HashMap<&str, &crate::engine::RunStepResult> = run_res
            .as_ref()
            .ok()
            .map(|r| r.steps.iter().map(|s| (s.step_id.as_str(), s)).collect())
            .unwrap_or_default();
        let diags_by_step: HashMap<&str, &sumex_distill::DistilledDiagnostics> = run_res
            .as_ref()
            .ok()
            .map(|r| {
                r.diagnostics
                    .iter()
                    .map(|d| (d.step_id.as_str(), d))
                    .collect()
            })
            .unwrap_or_default();
        if let Ok(ref r) = run_res
            && run_id.is_none()
        {
            run_id = Some(r.run_id.clone());
        }

        // Finalize any queued steps skipped due to upstream DAG failure, policy block, or runner error,
        // and reconcile any finished steps whose live PATCH failed or whose event was dropped.
        let (unreached_conc, unreached_title, unreached_summary, redacted_runner_err) =
            match &run_res {
                Ok(r) if r.state == "BLOCKED_BY_POLICY" => (
                    "cancelled",
                    "Cancelled — Blocked by Policy",
                    "Step did not execute because the run was blocked by Sumex policy guardrails.",
                    None,
                ),
                Ok(_) => (
                    "skipped",
                    "Skipped — Upstream DAG Failure",
                    "Step was skipped because an earlier dependency or wave failed.",
                    None,
                ),
                Err(e) if crate::engine::is_run_cancelled_error(e) => (
                    "cancelled",
                    "Cancelled — Superseded by Newer Commit",
                    "Step was cancelled because a newer commit was pushed to this pull request.",
                    None,
                ),
                Err(e) => (
                    "cancelled",
                    "Cancelled — Runner Error",
                    "Step was cancelled due to a pipeline runner error.",
                    Some(self.engine.redact_str(&format!("{e:#}"))),
                ),
            };
        let timed_out_step = redacted_runner_err
            .as_deref()
            .and_then(extract_timed_out_step_id);
        let mut unresolved_checks = Vec::new();
        for (sid, (check_id, prev_url)) in &step_checks {
            if completed_steps.contains(sid) {
                continue;
            }
            let check_name = format!("{check_prefix} / {sid}");
            let durl = self.details_url_for(run_id.as_deref(), Some(sid));
            let (conclusion, output) =
                if let Some(step) = finished_steps_by_id.get(sid.as_str()).copied() {
                    let summary = crate::engine::step_to_pb(step);
                    let clean_log = self.read_clean_cas_log(&step.raw_log_cas_hash).await;
                    let diag_opt = diags_by_step
                        .get(sid.as_str())
                        .copied()
                        .or_else(|| step_diags.get(sid));
                    let out = build_step_check_output_with_redactor(
                        &summary,
                        spec_by_id.get(sid),
                        diag_opt,
                        &clean_log,
                        &|s| self.engine.redact_str(s),
                    );
                    let conc = if step.state == "PASSED" {
                        "success"
                    } else {
                        "failure"
                    };
                    (conc, out)
                } else {
                    let out = if timed_out_step == Some(sid.as_str())
                        && let Some(ref full_err) = redacted_runner_err
                    {
                        let header = error_header_line(full_err);
                        serde_json::json!({
                            "title": truncate(&format!("Timed Out — {sid}"), 255),
                            "summary": truncate(header, 500),
                            "text": fenced_code_block("text", &truncate(full_err, 48_000)),
                        })
                    } else {
                        serde_json::json!({
                            "title": truncate(unreached_title, 255),
                            "summary": unreached_summary,
                        })
                    };
                    let conc = if timed_out_step == Some(sid.as_str()) {
                        "timed_out"
                    } else {
                        unreached_conc
                    };
                    (conc, out)
                };
            match self
                .patch_check_run_ext(
                    repo,
                    CheckRunPatch {
                        check_id: *check_id,
                        check_name: &check_name,
                        status: "completed",
                        conclusion: Some(conclusion),
                        details_url: durl.as_deref(),
                        output: output.clone(),
                    },
                )
                .await
            {
                Ok(maybe_url) => {
                    step_urls.insert(
                        sid.clone(),
                        maybe_url.or_else(|| prev_url.clone()).unwrap_or_default(),
                    );
                    completed_steps.insert(sid.clone());
                }
                Err(CheckRunWriteError::NotFound) => {
                    match self
                        .create_check_run_ext(CreateCheckRunParams {
                            repo,
                            check_name: &check_name,
                            sha,
                            status: "completed",
                            conclusion: Some(conclusion),
                            details_url: durl.as_deref(),
                            output,
                        })
                        .await
                    {
                        Ok((_, maybe_url)) => {
                            step_urls.insert(sid.clone(), maybe_url.unwrap_or_default());
                            completed_steps.insert(sid.clone());
                        }
                        Err(_) => unresolved_checks.push(sid.clone()),
                    }
                }
                Err(_) => unresolved_checks.push(sid.clone()),
            }
        }
        if let Ok(ref r) = run_res
            && !step_checks.is_empty()
        {
            for step in &r.steps {
                if step_checks.contains_key(&step.step_id)
                    || completed_steps.contains(&step.step_id)
                {
                    continue;
                }
                let sid = &step.step_id;
                let check_name = format!("{check_prefix} / {sid}");
                let durl = self.details_url_for(run_id.as_deref(), Some(sid));
                let summary = crate::engine::step_to_pb(step);
                let clean_log = self.read_clean_cas_log(&step.raw_log_cas_hash).await;
                let diag_opt = diags_by_step
                    .get(sid.as_str())
                    .copied()
                    .or_else(|| step_diags.get(sid));
                let output = build_step_check_output_with_redactor(
                    &summary,
                    spec_by_id.get(sid),
                    diag_opt,
                    &clean_log,
                    &|s| self.engine.redact_str(s),
                );
                let conclusion = if step.state == "PASSED" {
                    "success"
                } else {
                    "failure"
                };
                if let Ok((_, maybe_url)) = self
                    .create_check_run_ext(CreateCheckRunParams {
                        repo,
                        check_name: &check_name,
                        sha,
                        status: "completed",
                        conclusion: Some(conclusion),
                        details_url: durl.as_deref(),
                        output,
                    })
                    .await
                {
                    step_urls.insert(sid.clone(), maybe_url.unwrap_or_default());
                    completed_steps.insert(sid.clone());
                }
            }
        }

        (
            run_res,
            StepChecksOutcome {
                step_urls,
                unresolved_checks,
            },
        )
    }

    pub(super) async fn start_check_run(
        &self,
        repo: &str,
        check_name: &str,
        sha: &str,
        title: &str,
        summary: &str,
    ) -> Option<u64> {
        let output = serde_json::json!({
            "title": truncate(title, 255),
            "summary": truncate(summary, 500),
        });
        let mut existing = self.list_in_flight_check_runs(repo, sha).await;
        if let Some(entries) = existing.remove(check_name)
            && let Some((newest, duplicates)) = entries.split_first()
        {
            self.cancel_superseded_check_runs(
                repo,
                check_name,
                duplicates,
                "Cancelled — Superseded Duplicate Check Run",
                "Superseded by a newer Sumex CI run on this commit.",
            )
            .await;
            match self
                .patch_check_run_ext(
                    repo,
                    CheckRunPatch {
                        check_id: newest.id,
                        check_name,
                        status: "in_progress",
                        conclusion: None,
                        details_url: None,
                        output: output.clone(),
                    },
                )
                .await
            {
                Ok(_) => {
                    info!(repo = %repo, sha = %sha, check_run_id = newest.id, check_name, "reused existing in-progress GitHub Check Run");
                    return Some(newest.id);
                }
                Err(CheckRunWriteError::NotFound) => {}
                Err(err) => {
                    warn!(repo = %repo, sha = %sha, check_run_id = newest.id, check_name, ?err, "reusing existing Check Run id after PATCH error to avoid duplicate");
                    return Some(newest.id);
                }
            }
        }
        self.create_check_run_ext(CreateCheckRunParams {
            repo,
            check_name,
            sha,
            status: "in_progress",
            conclusion: None,
            details_url: None,
            output,
        })
        .await
        .ok()
        .map(|(id, _)| {
            info!(repo = %repo, sha = %sha, check_run_id = id, check_name, "started in-progress GitHub Check Run");
            id
        })
    }

    pub(super) async fn complete_res_check_run(
        &self,
        repo: &str,
        check_name: &str,
        sha: &str,
        check_run_id: Option<u64>,
        res: &crate::engine::RunResult,
        evidence_md: &str,
    ) -> Result<Option<String>> {
        let (conclusion, title, summary) = check_run_verdict_for_run(res);
        let annotations = build_check_run_annotations_with_redactor(&res.diagnostics, &|s| {
            self.engine.redact_str(s)
        });
        let mut output = serde_json::json!({
            "title": truncate(&title, 255),
            "summary": truncate(&summary, 60000),
            "text": super::sticky_comment::compact_markdown_for_limit(evidence_md, 60_000),
        });
        if !annotations.is_empty()
            && let Some(obj) = output.as_object_mut()
        {
            obj.insert(
                "annotations".to_string(),
                serde_json::Value::Array(annotations),
            );
        }
        let durl = self.details_url_for(Some(&res.run_id), None);
        self.complete_check_run_inner(CompleteCheckRunParams {
            repo,
            check_name,
            sha,
            check_run_id,
            conclusion,
            details_url: durl.as_deref(),
            output,
        })
        .await
    }

    pub(super) async fn report_policy_check(
        &self,
        repo: &str,
        sha: &str,
        res: &crate::engine::RunResult,
        target_url: Option<&str>,
    ) {
        self.report_policy_check_with_review(repo, sha, res, target_url, None)
            .await;
    }

    pub(super) async fn report_policy_check_with_review(
        &self,
        repo: &str,
        sha: &str,
        res: &crate::engine::RunResult,
        target_url: Option<&str>,
        semantic_diff: Option<&sumex_core::SemanticDiffSummary>,
    ) {
        if self.config.dry_run_status {
            return;
        }
        let (conclusion, title, summary) = policy_check_run_verdict(res);
        let durl = self
            .details_url_for(Some(&res.run_id), None)
            .or_else(|| target_url.map(String::from));
        let violations_md = if res.policy.violations.is_empty() {
            String::from("- None")
        } else {
            res.policy
                .violations
                .iter()
                .map(|v| format!("- `{v}`"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let review_addendum =
            super::review_synthesis::render_policy_review_addendum(res, semantic_diff);
        let text = format!(
            "### Sumex Policy Verdict\n\n- **Decision:** `{:?}`\n- **Risk Level:** `{:?}`\n- **Blast Radius:** `{:.2}`\n{review_addendum}- **Violations:**\n{violations_md}\n",
            res.policy.decision, res.policy.risk_level, res.policy.blast_radius_score
        );
        let output = serde_json::json!({
            "title": truncate(&title, 255),
            "summary": truncate(&summary, 60000),
            "text": truncate(&text, 60000),
        });
        if self
            .create_check_run_ext(CreateCheckRunParams {
                repo,
                check_name: "Sumex Policy",
                sha,
                status: "completed",
                conclusion: Some(conclusion),
                details_url: durl.as_deref(),
                output,
            })
            .await
            .is_ok()
        {
            return;
        }
        let (gh_state, desc) = policy_commit_status_for_run(res);
        let _ = self
            .post_commit_status(
                repo,
                sha,
                "Sumex Policy",
                gh_state,
                &truncate(&desc, 138),
                durl.as_deref(),
            )
            .await;
    }

    pub(super) async fn complete_check_run(
        &self,
        repo: &str,
        check_name: &str,
        sha: &str,
        check_run_id: Option<u64>,
        conclusion: &str,
        output: serde_json::Value,
    ) -> Result<Option<String>> {
        self.complete_check_run_inner(CompleteCheckRunParams {
            repo,
            check_name,
            sha,
            check_run_id,
            conclusion,
            details_url: None,
            output,
        })
        .await
    }

    pub(super) async fn complete_check_run_inner(
        &self,
        params: CompleteCheckRunParams<'_>,
    ) -> Result<Option<String>> {
        if self.config.dry_run_status {
            return Ok(None);
        }

        if let Some(id) = params.check_run_id {
            match self
                .patch_check_run_ext(
                    params.repo,
                    CheckRunPatch {
                        check_id: id,
                        check_name: params.check_name,
                        status: "completed",
                        conclusion: Some(params.conclusion),
                        details_url: params.details_url,
                        output: params.output.clone(),
                    },
                )
                .await
            {
                Ok(html_url_opt) => {
                    info!(
                        repo = %params.repo,
                        sha = %params.sha,
                        check_run_id = id,
                        conclusion = params.conclusion,
                        "updated GitHub Check Run to completed"
                    );
                    return Ok(html_url_opt);
                }
                Err(CheckRunWriteError::DryRun) => return Ok(None),
                Err(CheckRunWriteError::NotFound) => {
                    warn!(
                        repo = %params.repo,
                        sha = %params.sha,
                        check_run_id = id,
                        check_name = params.check_name,
                        "Check Run returned 404 on PATCH; falling back to POST creation"
                    );
                }
                Err(err) => {
                    anyhow::bail!(
                        "failed updating GitHub Check Run {id} ({}): {err:?}",
                        params.check_name
                    );
                }
            }
        }

        match self
            .create_check_run_ext(CreateCheckRunParams {
                repo: params.repo,
                check_name: params.check_name,
                sha: params.sha,
                status: "completed",
                conclusion: Some(params.conclusion),
                details_url: params.details_url,
                output: serde_json::json!({
                    "title": params.output.get("title").cloned().unwrap_or_else(|| serde_json::json!(params.check_name)),
                    "summary": params.output.get("summary").cloned().unwrap_or_else(|| serde_json::json!(params.conclusion)),
                    "text": params.output.get("text").cloned().unwrap_or_else(|| serde_json::json!("")),
                    "annotations": params.output.get("annotations").cloned().unwrap_or_else(|| serde_json::json!([])),
                }),
            })
            .await
        {
            Ok((_, html_url)) => {
                info!(
                    repo = %params.repo,
                    sha = %params.sha,
                    conclusion = params.conclusion,
                    "posted native GitHub Check Run"
                );
                Ok(html_url)
            }
            Err(CheckRunWriteError::DryRun) => Ok(None),
            Err(err) => anyhow::bail!(
                "failed creating GitHub Check Run ({}): {err:?}",
                params.check_name
            ),
        }
    }
}
