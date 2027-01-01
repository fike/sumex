// SPDX-License-Identifier: Apache-2.0

use super::GitHubPoller;
use super::api::parse_next_link;
use super::git_mirror::{
    load_planned_steps_for_commit, load_planned_steps_from_ts, validate_repo_slug,
};
use super::sticky_comment::{
    STICKY_EVIDENCE_MARKER, STICKY_ON_DEMAND_MARKER, StickyRunEntry, encode_sticky_head_tag,
};
use crate::engine::{PatchSubmission, TrustedExecutionOptions};
use anyhow::Result;
use futures::stream::{FuturesUnordered, StreamExt};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use tracing::{info, warn};

const MAX_CHECK_RUN_PAGES: usize = 5;
pub(super) const DEFAULT_CHECK_RUN_RETRY_BASE_MS: u64 = 250;
const MAX_CHECK_RUN_WRITE_ATTEMPTS: u32 = 3;
const MAX_TERMINAL_CHECK_RUN_WRITE_ATTEMPTS: u32 = 5;
pub(super) const MAX_CONCURRENT_CHECK_RUN_UPDATES: usize = 6;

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

pub(super) fn should_mark_step_ready(was_empty: bool, in_flight: bool) -> bool {
    was_empty && !in_flight
}

pub(super) fn cache_entry_for_cas_log(cas_hash: &str, loaded: &str) -> Option<(String, String)> {
    (!cas_hash.is_empty()).then(|| (cas_hash.to_string(), loaded.to_string()))
}

#[derive(Debug, Default)]
pub(super) struct StepChecksOutcome {
    pub(super) step_urls: HashMap<String, String>,
    pub(super) unresolved_checks: Vec<String>,
    pub(super) step_logs: HashMap<String, String>,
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

pub(super) fn build_check_run_payload(
    check_name: &str,
    sha: Option<&str>,
    status: &str,
    conclusion: Option<&str>,
    details_url: Option<&str>,
    started_at: Option<&str>,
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
        if let Some(ts) = started_at {
            obj.insert(
                "started_at".to_string(),
                serde_json::Value::String(ts.to_string()),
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

pub(super) struct RunCheckCompletion<'a> {
    pub(super) repo: &'a str,
    pub(super) check_name: &'a str,
    pub(super) sha: &'a str,
    pub(super) check_run_id: Option<u64>,
    pub(super) res: &'a crate::engine::RunResult,
    pub(super) evidence_md: &'a str,
    pub(super) posted_step_ids: &'a std::collections::HashSet<String>,
}

pub(super) struct CheckRunPatch<'a> {
    pub(super) check_id: u64,
    pub(super) check_name: &'a str,
    pub(super) status: &'a str,
    pub(super) conclusion: Option<&'a str>,
    pub(super) details_url: Option<&'a str>,
    pub(super) started_at: Option<&'a str>,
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
    let mut unmatched_tick_lens = std::collections::HashSet::new();
    let mut idx = 0usize;
    let mut prev_char: Option<char> = None;

    while let Some(rest) = raw.get(idx..) {
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch == '`' {
            let tick_len = rest.bytes().take_while(|&b| b == b'`').count();
            let after_open = idx + tick_len;
            let mut close_start = None;
            if !unmatched_tick_lens.contains(&tick_len) {
                let mut scan = after_open;
                while let Some(srest) = raw.get(scan..) {
                    let Some(sc) = srest.chars().next() else {
                        break;
                    };
                    if sc == '`' {
                        let run = srest.bytes().take_while(|&b| b == b'`').count();
                        if run == tick_len {
                            close_start = Some(scan);
                            break;
                        }
                        scan += run;
                    } else {
                        scan += sc.len_utf8();
                    }
                }
                if close_start.is_none() {
                    unmatched_tick_lens.insert(tick_len);
                }
            }
            if let Some(end_open) = close_start {
                let close_end = end_open + tick_len;
                if let Some(span) = raw.get(idx..close_end) {
                    for sc in span.chars() {
                        if matches!(sc, '\r' | '\n') {
                            out.push(' ');
                        } else {
                            out.push(sc);
                        }
                    }
                }
                prev_char = Some('`');
                idx = close_end;
                continue;
            }
            for _ in 0..tick_len {
                out.push('`');
            }
            prev_char = Some('`');
            idx = after_open;
            continue;
        }
        let next_char = rest.get(ch.len_utf8()..).and_then(|s| s.chars().next());
        match ch {
            '\r' | '\n' => out.push(' '),
            '\\' => out.push_str("\\\\"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '@' if !prev_char.is_some_and(char::is_alphanumeric)
                && next_char.is_some_and(char::is_alphanumeric) =>
            {
                out.push('@');
                out.push('\u{200B}');
            }
            _ => out.push(ch),
        }
        prev_char = Some(ch);
        idx += ch.len_utf8();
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

pub(super) fn is_advisory_failed_step(step: &crate::engine::RunStepResult) -> bool {
    step.state == "ADVISORY_FAILED"
}

pub(super) fn is_blocking_failed_step(step: &crate::engine::RunStepResult) -> bool {
    step.state != "PASSED" && step.state != "CANCELLED" && step.state != "ADVISORY_FAILED"
}

fn downgrade_advisory_annotations(annotations: &mut [serde_json::Value]) {
    for ann in annotations {
        if let Some(obj) = ann.as_object_mut()
            && obj.get("annotation_level").and_then(|v| v.as_str()) == Some("failure")
        {
            obj.insert(
                "annotation_level".to_string(),
                serde_json::Value::String("warning".to_string()),
            );
        }
    }
}

pub(super) fn build_step_check_output_with_redactor(
    summary: &crate::engine::pb::StepSummary,
    spec: Option<&sumex_core::StepSpec>,
    diag_opt: Option<&sumex_distill::DistilledDiagnostics>,
    clean_log: &str,
    redact: &dyn Fn(&str) -> String,
) -> serde_json::Value {
    let passed = summary.state == crate::engine::pb::RunState::Passed as i32;
    let cancelled = summary.state == crate::engine::pb::RunState::Cancelled as i32;
    let advisory_failed = summary.state == crate::engine::pb::RunState::AdvisoryFailed as i32;
    let state_label = if passed {
        "PASSED"
    } else if cancelled {
        "CANCELLED"
    } else if advisory_failed {
        "ADVISORY_FAILED"
    } else {
        "FAILED"
    };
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
    } else if cancelled {
        "Cancelled (sibling step in wave failed)".to_string()
    } else if advisory_failed {
        if let Some(msg) = diag_opt.and_then(format_first_diag_summary) {
            truncate(&format!("Advisory warning — {}", redact(&msg)), 240)
        } else {
            format!(
                "Advisory warning (exit {}) in {} ms ({worker_label})",
                summary.exit_code, summary.duration_ms
            )
        }
    } else if let Some(msg) = diag_opt.and_then(format_first_diag_summary) {
        truncate(&redact(&msg), 240)
    } else {
        format!(
            "Failed (exit {}) in {} ms ({worker_label})",
            summary.exit_code, summary.duration_ms
        )
    };

    let step_id_safe = super::sticky_comment::sanitize_code_cell(&redact(&summary.step_id));
    let step_label = spec
        .and_then(|s| s.name.as_deref())
        .map(|n| {
            format!(
                "`{step_id_safe}` ({})",
                super::sticky_comment::escape_table_cell(&redact(n))
            )
        })
        .unwrap_or_else(|| format!("`{step_id_safe}`"));
    let cmd_line = spec
        .map(|s| {
            super::sticky_comment::sanitize_code_cell(&redact(&format_step_command_preview(s, 300)))
        })
        .unwrap_or_else(|| "-".to_string());
    let runner_backend_safe =
        super::sticky_comment::sanitize_code_cell(&redact(&summary.runner_backend));
    let worker_label_safe = super::sticky_comment::sanitize_code_cell(&redact(worker_label));
    let cas_hash_safe = super::sticky_comment::sanitize_code_cell(&summary.raw_log_cas_hash);
    let status_badge = if passed {
        if summary.advisory {
            format!("✅ `PASSED` (advisory, exit `{}`)", summary.exit_code)
        } else {
            format!("✅ `PASSED` (exit `{}`)", summary.exit_code)
        }
    } else if cancelled {
        format!("⚪ `{state_label}` (sibling step in wave failed)")
    } else if advisory_failed {
        format!(
            "⚠️ `ADVISORY_FAILED` (non-blocking, exit `{}`)",
            summary.exit_code
        )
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
         | **Queue Wait** | `{} ms` |\n\
         | **Execution Duration** | {duration_col} |\n\
         | **Cache** | {cache_col} |\n\
         | **Runner / Worker** | `{runner_backend_safe}` / `{worker_label_safe}` |\n\
         | **CAS Log SHA-256** | `{cas_hash_safe}` |\n",
        summary.queue_wait_ms,
    );

    let mut text_md = String::new();
    if let Some(report) = diag_opt
        && !report.diagnostics.is_empty()
    {
        let heading = if advisory_failed {
            "#### ⚠️ Distilled Advisory Findings\n\n"
        } else if passed {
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
        let mut anns =
            build_check_run_annotations_with_redactor(std::slice::from_ref(report), redact);
        if advisory_failed {
            downgrade_advisory_annotations(&mut anns);
        }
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

pub(super) use super::error_classify::{
    RunnerErrorCategory, classify_runner_anyhow_error, classify_runner_error, error_header_line,
    extract_timed_out_step_id, is_non_retryable_runner_error, runner_error_metric_pool,
    runner_error_remediation_hint_for_error,
};
#[cfg(test)]
pub(super) use super::error_classify::{
    is_non_retryable_pool_b_oom, is_non_retryable_step_timeout,
};

pub(super) fn format_timed_out_step_check_text(full_err: &str) -> String {
    if full_err.contains("--- partial output (tail) ---") {
        fenced_code_block("text", &truncate(full_err, 48_000))
    } else {
        fenced_code_block(
            "text",
            &format!(
                "{}\n\n(no stdout/stderr output was captured before timeout)",
                truncate(full_err, 47_900)
            ),
        )
    }
}

pub(super) fn should_ignore_step_queued(
    started_steps: &HashSet<String>,
    completed_steps: &HashSet<String>,
    step_id: &str,
) -> bool {
    started_steps.contains(step_id) || completed_steps.contains(step_id)
}

#[cfg(test)]
pub(super) fn build_runner_error_markdown_with_attempts(
    pr_number: u64,
    sha: &str,
    full_err: &str,
    attempt: u32,
    max_attempts: u32,
) -> String {
    build_runner_error_markdown_for_context(
        pr_number,
        sha,
        full_err,
        attempt,
        max_attempts,
        false,
        false,
    )
}

pub(super) fn build_runner_error_markdown_for_context(
    pr_number: u64,
    sha: &str,
    full_err: &str,
    attempt: u32,
    max_attempts: u32,
    is_on_demand: bool,
    retries_suppressed: bool,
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
    let marker = if is_on_demand {
        STICKY_ON_DEMAND_MARKER
    } else {
        STICKY_EVIDENCE_MARKER
    };
    let heading = if is_on_demand {
        "Sumex CI (On-Demand)"
    } else {
        "Sumex CI"
    };
    let suppressed_early =
        !is_on_demand && retries_suppressed && max_attempts > 0 && attempt < max_attempts;
    let exhausted = !is_on_demand && max_attempts > 0 && attempt >= max_attempts;
    let circuit_note = if suppressed_early {
        format!(
            "\n\n> **Circuit Breaker Open:** Automatic retries were suppressed after attempt {attempt}/{max_attempts} for commit `{short_sha}`. Click **Re-run** in GitHub Checks, comment `/recheck` (trusted maintainer), call `POST /admin/github/rerun`, or push a new commit to re-run CI after resolving the underlying issue."
        )
    } else if exhausted {
        format!(
            "\n\n> **Circuit Breaker Open:** Automatic retries are exhausted ({attempt}/{max_attempts}) for commit `{short_sha}`. Click **Re-run** in GitHub Checks, comment `/recheck` (trusted maintainer), call `POST /admin/github/rerun`, or push a new commit to re-run CI after resolving the underlying issue."
        )
    } else if !is_on_demand && max_attempts > 0 && attempt > 0 {
        format!("\n\n- **Attempt:** `{attempt}/{max_attempts}`")
    } else {
        String::new()
    };
    format!(
        "{marker}\n\
         {head_tag}\n\
         ### ❌ {heading} — PR #{pr_number} (`RUNNER_ERROR`)\n\n\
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
    if let Some(fs) = res.steps.iter().find(|s| is_blocking_failed_step(s)) {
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
        format!("{} risk", res.policy.risk_level.as_str())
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
    let advisory_warnings = res
        .steps
        .iter()
        .filter(|s| is_advisory_failed_step(s))
        .count();
    let advisory_summary_suffix = if advisory_warnings > 0 {
        format!(" | {advisory_warnings} advisory warning(s)")
    } else {
        String::new()
    };
    if res.state == "PASSED"
        && res.policy.decision == sumex_policy::PolicyDecision::HumanReviewRequired
    {
        let reason = human_review_reason(res);
        let advisory_title_suffix = if advisory_warnings > 0 {
            format!(", {advisory_warnings} advisory warning(s)")
        } else {
            String::new()
        };
        return (
            "success",
            format!(
                "Sumex CI — PASSED (Human review required{advisory_title_suffix}, {} ms)",
                res.patch_to_feedback_ms
            ),
            format!(
                "Human review required ({reason}){advisory_summary_suffix} | Blast Radius {:.2} | Run `{}` | SLSA `{}`",
                res.policy.blast_radius_score, res.run_id, res.provenance_cas_hash
            ),
        );
    }
    let conclusion = if res.state == "CANCELLED" {
        "cancelled"
    } else if res.state == "PASSED" && res.policy.decision != sumex_policy::PolicyDecision::Block {
        "success"
    } else {
        "failure"
    };
    let title = if res.state == "PASSED" && advisory_warnings > 0 {
        format!(
            "Sumex CI — PASSED ({advisory_warnings} advisory warning(s), {} ms)",
            res.patch_to_feedback_ms
        )
    } else {
        format!("Sumex CI — {} ({} ms)", res.state, res.patch_to_feedback_ms)
    };
    (
        conclusion,
        title,
        format!(
            "Blast Radius {:.2}{advisory_summary_suffix} | Run `{}` | SLSA `{}`",
            res.policy.blast_radius_score, res.run_id, res.provenance_cas_hash
        ),
    )
}

pub(super) fn commit_status_for_run(
    res: &crate::engine::RunResult,
    passed_prefix: &str,
) -> (&'static str, String) {
    if res.state == "PASSED" {
        let advisory_warnings = res
            .steps
            .iter()
            .filter(|s| is_advisory_failed_step(s))
            .count();
        let advisory_suffix = if advisory_warnings > 0 {
            format!(", {advisory_warnings} advisory warning(s)")
        } else {
            String::new()
        };
        let short_slsa = short_slsa_digest(&res.provenance_cas_hash);
        match res.policy.decision {
            sumex_policy::PolicyDecision::HumanReviewRequired => {
                let reason = human_review_reason(res);
                (
                    "success",
                    format!(
                        "{passed_prefix} in {}ms (Human review required: {reason}{advisory_suffix}) | SLSA {short_slsa}",
                        res.patch_to_feedback_ms
                    ),
                )
            }
            sumex_policy::PolicyDecision::Block => ("failure", build_overall_failure_desc(res)),
            sumex_policy::PolicyDecision::Allow | sumex_policy::PolicyDecision::AutoMerge => (
                "success",
                format!(
                    "{passed_prefix} in {}ms ({}{advisory_suffix}) | SLSA {short_slsa}",
                    res.patch_to_feedback_ms,
                    res.policy.decision.as_str()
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
        format!(
            "Sumex Policy — BLOCKED ({} risk)",
            res.policy.risk_level.as_str()
        ),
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
                    "Sumex Policy — Human Review Required ({} risk)",
                    res.policy.risk_level.as_str()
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
                "Sumex Policy — {} ({} risk)",
                res.policy.decision.as_str(),
                res.policy.risk_level.as_str()
            ),
            format!(
                "Policy {} ({} risk) | Blast Radius {:.2} | Run `{}` | SLSA `{}`",
                res.policy.decision.as_str(),
                res.policy.risk_level.as_str(),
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
                "{} ({} risk, {}ms) | SLSA {short_slsa}",
                res.policy.decision.as_str(),
                res.policy.risk_level.as_str(),
                res.patch_to_feedback_ms
            ),
        ),
    }
}

pub(super) fn clamp_check_run_output(mut output: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = output.as_object_mut() {
        if let Some(val) = obj.get("title").and_then(|v| v.as_str()).map(String::from) {
            obj.insert(
                "title".to_string(),
                serde_json::Value::String(truncate(&val, 255)),
            );
        }
        for key in ["summary", "text"] {
            if let Some(val) = obj.get(key).and_then(|v| v.as_str()).map(String::from) {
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

pub(super) fn build_completed_step_payload(
    summary: &crate::engine::pb::StepSummary,
    spec_opt: Option<&sumex_core::StepSpec>,
    diag_opt: Option<&sumex_distill::DistilledDiagnostics>,
    clean_log: &str,
    redact: &dyn Fn(&str) -> String,
) -> (&'static str, serde_json::Value) {
    let output =
        build_step_check_output_with_redactor(summary, spec_opt, diag_opt, clean_log, redact);
    let conclusion = if summary.state == crate::engine::pb::RunState::Passed as i32 {
        "success"
    } else if summary.state == crate::engine::pb::RunState::Cancelled as i32 {
        "cancelled"
    } else if summary.state == crate::engine::pb::RunState::AdvisoryFailed as i32 {
        "neutral"
    } else {
        "failure"
    };
    (conclusion, output)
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
    pub(super) check_name: &'a str,
    pub(super) status_context: &'a str,
    pub(super) is_on_demand: bool,
    pub(super) err: &'a anyhow::Error,
    pub(super) active_token: Option<&'a str>,
    pub(super) attempt: u32,
    pub(super) max_attempts: u32,
    pub(super) retries_suppressed: bool,
}

impl GitHubPoller {
    pub(super) async fn report_runner_error(&self, report: RunnerErrorReport<'_>) {
        let full_err = self.sanitize_error(&format!("{:#}", report.err), report.active_token);
        let category = classify_runner_anyhow_error(report.err);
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
        let md = build_runner_error_markdown_for_context(
            report.pr_number,
            report.sha,
            &full_err,
            report.attempt,
            report.max_attempts,
            report.is_on_demand,
            report.retries_suppressed,
        );
        let marker = if report.is_on_demand {
            STICKY_ON_DEMAND_MARKER
        } else {
            STICKY_EVIDENCE_MARKER
        };
        let evidence_url = self
            .upsert_pr_evidence_comment_with_marker(report.repo, report.pr_number, &md, marker)
            .await
            .ok()
            .flatten();

        let suppressed_early = !report.is_on_demand
            && report.retries_suppressed
            && report.max_attempts > 0
            && report.attempt < report.max_attempts;
        let exhausted = !report.is_on_demand
            && report.max_attempts > 0
            && report.attempt >= report.max_attempts;
        let heading = if report.is_on_demand {
            "Sumex CI (On-Demand)"
        } else {
            "Sumex CI"
        };
        let title = if suppressed_early {
            format!(
                "{heading} — Runner Error (PR #{}, retries suppressed after attempt {}/{})",
                report.pr_number, report.attempt, report.max_attempts
            )
        } else if exhausted {
            format!(
                "{heading} — Runner Error (PR #{}, retries exhausted {}/{})",
                report.pr_number, report.attempt, report.max_attempts
            )
        } else {
            format!("{heading} — Runner Error (PR #{})", report.pr_number)
        };
        let summary = if suppressed_early {
            format!(
                "Circuit breaker open (automatic retries suppressed after attempt {}/{}). {full_err}",
                report.attempt, report.max_attempts
            )
        } else if exhausted {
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
                report.check_name,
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

        let status_prefix = if suppressed_early {
            "Sumex runner error (retries suppressed)"
        } else if exhausted {
            "Sumex runner error (retries exhausted)"
        } else {
            "Sumex runner error"
        };
        let _ = self
            .post_commit_status(
                report.repo,
                report.sha,
                report.status_context,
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
        match self
            .send_check_run_write(repo, reqwest::Method::POST, &url, &body, context)
            .await
        {
            Ok(_) | Err(CheckRunWriteError::DryRun) => Ok(()),
            Err(err) => anyhow::bail!("failed to post GitHub commit status ({context}): {err:?}"),
        }
    }

    pub(super) async fn read_clean_cas_log(&self, cas_hash: &str) -> String {
        match self.engine.cas.get_blob(cas_hash).await {
            Ok(bytes) => {
                let raw = strip_ansi_codes(String::from_utf8_lossy(&bytes).trim());
                if raw.trim().is_empty() {
                    "(empty output)".to_string()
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
        check_prefix: &str,
        res: &crate::engine::RunResult,
        step_check_urls: &HashMap<String, String>,
        fallback_url: Option<&str>,
    ) {
        for step in &res.steps {
            if step_check_urls.contains_key(&step.step_id) || step.state == "CANCELLED" {
                continue;
            }
            let (st_state, st_desc) = if step.state == "PASSED" {
                (
                    "success",
                    format!(
                        "{} in {}ms (cache: {})",
                        step.state, step.duration_ms, step.cache_hit
                    ),
                )
            } else if is_advisory_failed_step(step) {
                (
                    "success",
                    format!(
                        "ADVISORY_FAILED (non-blocking) — {}",
                        build_step_failure_desc(res, step)
                    ),
                )
            } else {
                ("failure", build_step_failure_desc(res, step))
            };
            let _ = self
                .post_commit_status(
                    repo,
                    sha,
                    &format!("{check_prefix} / {}", step.step_id),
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
        self.send_check_run_write_with_attempts(
            repo,
            method,
            url,
            body,
            context_label,
            MAX_CHECK_RUN_WRITE_ATTEMPTS,
        )
        .await
    }

    async fn send_check_run_write_with_attempts(
        &self,
        repo: &str,
        method: reqwest::Method,
        url: &str,
        body: &serde_json::Value,
        context_label: &str,
        max_attempts: u32,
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
        let max_attempts = max_attempts.max(1);
        let mut attempt: u32 = 0;
        let mut refreshed_401 = false;
        for _ in 0..=max_attempts {
            let client = self
                .http_client()
                .map_err(|e| CheckRunWriteError::ClientError(e.to_string()))?;
            let mut req = client
                .request(method.clone(), url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .json(body);
            let token = match self.resolve_auth_token(repo).await {
                Ok(t) => t,
                Err(e) => {
                    warn!(repo = %repo, context = context_label, error = %e, "failed resolving GitHub auth token for check-run write");
                    return Err(CheckRunWriteError::Transient(e.to_string()));
                }
            };
            if let Some(ref tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    attempt = attempt.saturating_add(1);
                    let sanitized = self.sanitize_error(&e.to_string(), token.as_deref());
                    warn!(repo = %repo, %method, attempt, max_attempts, error = %sanitized, context = context_label, "GitHub Check Run write transport error");
                    if attempt == max_attempts {
                        return Err(CheckRunWriteError::Transient(sanitized));
                    }
                    let delay = check_run_retry_delay_ms(self.check_run_retry_base_ms, attempt);
                    tokio::time::sleep(crate::http_util::jittered_backoff(
                        std::time::Duration::from_millis(delay),
                        std::time::Duration::from_millis(2_500),
                    ))
                    .await;
                    continue;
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
            warn!(repo = %repo, %method, %status, attempt, max_attempts, error = %sanitized, context = context_label, "GitHub Check Run write failed");
            if !should_retry_check_run_write(&err) || attempt == max_attempts {
                return Err(err);
            }
            let delay = check_run_retry_delay_ms(self.check_run_retry_base_ms, attempt);
            tokio::time::sleep(crate::http_util::jittered_backoff(
                std::time::Duration::from_millis(delay),
                std::time::Duration::from_millis(2_500),
            ))
            .await;
        }
        Err(CheckRunWriteError::Transient(
            "exhausted GitHub write retries".into(),
        ))
    }

    pub(super) async fn create_check_run_ext(
        &self,
        params: CreateCheckRunParams<'_>,
    ) -> std::result::Result<(u64, Option<String>), CheckRunWriteError> {
        self.create_check_run_with_attempts(params, MAX_CHECK_RUN_WRITE_ATTEMPTS)
            .await
    }

    pub(super) async fn create_check_run_with_attempts(
        &self,
        params: CreateCheckRunParams<'_>,
        max_attempts: u32,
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
            None,
            params.output,
        );
        let val = self
            .send_check_run_write_with_attempts(
                params.repo,
                reqwest::Method::POST,
                &url,
                &body,
                params.check_name,
                max_attempts,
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
        self.patch_check_run_with_attempts(repo, patch, MAX_CHECK_RUN_WRITE_ATTEMPTS)
            .await
    }

    pub(super) async fn patch_check_run_with_attempts(
        &self,
        repo: &str,
        patch: CheckRunPatch<'_>,
        max_attempts: u32,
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
            patch.started_at,
            patch.output,
        );
        let val = self
            .send_check_run_write_with_attempts(
                repo,
                reqwest::Method::PATCH,
                &url,
                &body,
                patch.check_name,
                max_attempts,
            )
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
        let mut token = match self.resolve_auth_token(repo).await {
            Ok(t) => t,
            Err(e) => {
                warn!(repo = %repo, error = %e, "failed resolving GitHub auth token when listing check runs");
                return out;
            }
        };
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
            let mut resp = None;
            for attempt in 0..2 {
                let mut req = client
                    .get(&url)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28");
                if let Some(ref tok) = token {
                    req = req.bearer_auth(tok);
                }
                let Ok(r) = req.send().await else {
                    break;
                };
                if attempt == 0
                    && r.status() == reqwest::StatusCode::UNAUTHORIZED
                    && self.config.app_auth.is_some()
                {
                    self.invalidate_auth_token(repo).await;
                    token = match self.resolve_auth_token(repo).await {
                        Ok(t) => t,
                        Err(e) => {
                            warn!(repo = %repo, error = %e, "failed refreshing GitHub auth token after 401 listing check runs");
                            break;
                        }
                    };
                    continue;
                }
                resp = Some(r);
                break;
            }
            let Some(resp) = resp else {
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
                        started_at: None,
                        output: output.clone(),
                    },
                )
                .await;
        }
    }

    async fn prepare_single_step_check_run(
        &self,
        repo: &str,
        sha: &str,
        check_prefix: &str,
        spec: &sumex_core::StepSpec,
        existing_entries: Option<Vec<ExistingCheckRun>>,
    ) -> Result<(String, u64, Option<String>), CheckRunWriteError> {
        let check_name = format!("{check_prefix} / {}", spec.id);
        let cmd_preview = super::sticky_comment::sanitize_code_cell(
            &self
                .engine
                .redact_str(&format_step_command_preview(spec, 240)),
        );
        let output = serde_json::json!({
            "title": truncate(&format!("Queued — {}", spec.id), 255),
            "summary": format!("Queued — waiting for upstream DAG waves and an available worker slot...\n\n- **Command:** `{cmd_preview}`\n- **Stage:** `{}`", spec.stage.as_str()),
        });
        if let Some(entries) = existing_entries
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
                        started_at: None,
                        output: output.clone(),
                    },
                )
                .await
            {
                Ok(maybe_url) => {
                    return Ok((
                        spec.id.clone(),
                        newest.id,
                        maybe_url.or_else(|| newest.html_url.clone()),
                    ));
                }
                Err(CheckRunWriteError::NotFound) => {}
                Err(err) => {
                    warn!(repo = %repo, sha = %sha, check_id = newest.id, %check_name, ?err, "reusing existing step Check Run after transient PATCH failure to avoid duplicate");
                    return Ok((spec.id.clone(), newest.id, newest.html_url.clone()));
                }
            }
        }
        self.create_check_run_ext(CreateCheckRunParams {
            repo,
            check_name: &check_name,
            sha,
            status: "queued",
            conclusion: None,
            details_url: None,
            output,
        })
        .await
        .map(|(id, url)| (spec.id.clone(), id, url))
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
            load_planned_steps_from_ts(
                trusted_ts,
                &sub.stages,
                &sub.target_steps,
                &self.engine.dsl_eval_semaphore,
            )
            .await
        } else if options.force_high_risk_isolation {
            // Untrusted PR without a base `.sumex/pipeline.ts`: never inspect head commit's pipeline.
            Vec::new()
        } else {
            load_planned_steps_for_commit(
                mirror_path,
                sha,
                &sub.stages,
                &sub.target_steps,
                &self.engine.dsl_eval_semaphore,
            )
            .await
        };
        let spec_by_id: HashMap<String, sumex_core::StepSpec> = planned_steps
            .iter()
            .map(|s| (s.id.clone(), s.clone()))
            .collect();

        let mut existing = self.list_in_flight_check_runs(repo, sha).await;
        let mut step_checks: HashMap<String, (u64, Option<String>)> = HashMap::new();
        if let Some(first_spec) = planned_steps.first() {
            let first_name = format!("{check_prefix} / {}", first_spec.id);
            let first_existing = existing.remove(&first_name);
            match self
                .prepare_single_step_check_run(repo, sha, check_prefix, first_spec, first_existing)
                .await
            {
                Ok((sid, id, url)) => {
                    step_checks.insert(sid, (id, url));
                }
                Err(_) => {
                    // Token lacks Checks API write permission (or transient error); fall back cleanly.
                    return (
                        self.engine
                            .execute_patch_with_options(sub, options, None)
                            .await,
                        StepChecksOutcome::default(),
                    );
                }
            }
            let remaining: Vec<(sumex_core::StepSpec, Option<Vec<ExistingCheckRun>>)> =
                planned_steps
                    .get(1..)
                    .unwrap_or_default()
                    .iter()
                    .map(|spec| {
                        let cname = format!("{check_prefix} / {}", spec.id);
                        (spec.clone(), existing.remove(&cname))
                    })
                    .collect();
            if !remaining.is_empty() {
                let prepared = futures::stream::iter(remaining)
                    .map(|(spec, entries)| async move {
                        self.prepare_single_step_check_run(repo, sha, check_prefix, &spec, entries)
                            .await
                    })
                    .buffer_unordered(MAX_CONCURRENT_CHECK_RUN_UPDATES)
                    .collect::<Vec<_>>()
                    .await;
                for (sid, id, url) in prepared.into_iter().flatten() {
                    step_checks.insert(sid, (id, url));
                }
            }
        }
        let step_prefix = format!("{check_prefix} / ");
        let orphan_items: Vec<(String, ExistingCheckRun)> = existing
            .into_iter()
            .filter(|(name, _)| name.starts_with(&step_prefix))
            .flat_map(|(name, entries)| entries.into_iter().map(move |e| (name.clone(), e)))
            .collect();
        if !orphan_items.is_empty() {
            let orphan_output = serde_json::json!({
                "title": truncate("Cancelled — Orphaned Check Run", 255),
                "summary": truncate("Step is no longer part of the active pipeline for this commit.", 500),
            });
            futures::stream::iter(orphan_items)
                .map(|(orphan_name, entry)| {
                    let output = orphan_output.clone();
                    async move {
                        let _ = self
                            .patch_check_run_ext(
                                repo,
                                CheckRunPatch {
                                    check_id: entry.id,
                                    check_name: &orphan_name,
                                    status: "completed",
                                    conclusion: Some("cancelled"),
                                    details_url: None,
                                    started_at: None,
                                    output,
                                },
                            )
                            .await;
                    }
                })
                .buffer_unordered(MAX_CONCURRENT_CHECK_RUN_UPDATES)
                .collect::<Vec<()>>()
                .await;
        }

        enum LiveStepEvent {
            Queued {
                step_id: String,
                run_id: Option<String>,
                check_id: u64,
                concurrency_group: String,
                queue_position: u64,
                reason: String,
            },
            Started {
                step_id: String,
                run_id: Option<String>,
                check_id: u64,
                runner_backend: String,
                worker_id: String,
                queue_wait_ms: u64,
                started_at_iso: String,
            },
            Finished {
                step_id: String,
                run_id: Option<String>,
                summary: Box<crate::engine::pb::StepSummary>,
                diag: Option<Box<sumex_distill::DistilledDiagnostics>>,
                existing_check: Option<(u64, Option<String>)>,
                started_at_iso: Option<String>,
            },
        }
        struct LiveUpdateResult {
            step_id: String,
            finished_url: Option<String>,
            finished_completed: bool,
            cached_log: Option<(String, String)>,
        }

        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<crate::engine::pb::RunEvent>(
            crate::engine::RUN_EVENT_CHANNEL_CAPACITY,
        );
        let mut run_id: Option<String> = None;
        let mut step_diags: HashMap<String, sumex_distill::DistilledDiagnostics> = HashMap::new();
        let mut started_steps: HashSet<String> = HashSet::new();
        let mut started_at_by_step: HashMap<String, String> = HashMap::new();
        let mut completed_steps: HashSet<String> = HashSet::new();
        let mut step_urls: HashMap<String, String> = HashMap::new();
        let mut step_logs: HashMap<String, String> = HashMap::new();

        let consume_events = async {
            let mut pending_by_step: HashMap<String, VecDeque<LiveStepEvent>> = HashMap::new();
            let mut ready_steps: VecDeque<String> = VecDeque::new();
            let mut in_flight_steps: HashSet<String> = HashSet::new();
            let mut in_flight: FuturesUnordered<
                std::pin::Pin<Box<dyn std::future::Future<Output = LiveUpdateResult> + Send + '_>>,
            > = FuturesUnordered::new();
            let mut ev_closed = false;

            let enqueue = |sid: String,
                           event: LiveStepEvent,
                           pending_by_step: &mut HashMap<String, VecDeque<LiveStepEvent>>,
                           ready_steps: &mut VecDeque<String>,
                           in_flight_steps: &HashSet<String>| {
                let q = pending_by_step.entry(sid.clone()).or_default();
                let was_empty = q.is_empty();
                q.push_back(event);
                if should_mark_step_ready(was_empty, in_flight_steps.contains(&sid)) {
                    ready_steps.push_back(sid);
                }
            };

            loop {
                while in_flight.len() < MAX_CONCURRENT_CHECK_RUN_UPDATES {
                    let Some(sid) = ready_steps.pop_front() else {
                        break;
                    };
                    let Some(event) = pending_by_step.get_mut(&sid).and_then(VecDeque::pop_front)
                    else {
                        continue;
                    };
                    let spec_opt = spec_by_id.get(&sid).cloned();
                    in_flight_steps.insert(sid);
                    in_flight.push(Box::pin(async move {
                        match event {
                            LiveStepEvent::Queued {
                                step_id,
                                run_id: ev_run_id,
                                check_id,
                                concurrency_group,
                                queue_position,
                                reason,
                            } => {
                                let check_name = format!("{check_prefix} / {step_id}");
                                let cmd_line = spec_opt
                                    .as_ref()
                                    .map(|s| {
                                        super::sticky_comment::sanitize_code_cell(
                                            &self
                                                .engine
                                                .redact_str(&format_step_command_preview(s, 240)),
                                        )
                                    })
                                    .unwrap_or_else(|| "-".to_string());
                                let group_safe = super::sticky_comment::sanitize_code_cell(
                                    &self.engine.redact_str(&concurrency_group),
                                );
                                let reason_safe = super::sticky_comment::escape_table_cell(
                                    &self.engine.redact_str(&reason),
                                );
                                let output = serde_json::json!({
                                    "title": truncate(
                                        &format!(
                                            "Queued — {step_id} ({concurrency_group} #{queue_position})"
                                        ),
                                        255
                                    ),
                                    "summary": format!(
                                        "{reason_safe}\n\n- **Concurrency Group:** `{group_safe}`\n- **Queue Position:** `#{queue_position}`\n- **Command:** `{cmd_line}`"
                                    ),
                                });
                                let durl =
                                    self.details_url_for(ev_run_id.as_deref(), Some(&step_id));
                                let _ = self
                                    .patch_check_run_ext(
                                        repo,
                                        CheckRunPatch {
                                            check_id,
                                            check_name: &check_name,
                                            status: "queued",
                                            conclusion: None,
                                            details_url: durl.as_deref(),
                                            started_at: None,
                                            output,
                                        },
                                    )
                                    .await;
                                LiveUpdateResult {
                                    step_id,
                                    finished_url: None,
                                    finished_completed: false,
                                    cached_log: None,
                                }
                            }
                            LiveStepEvent::Started {
                                step_id,
                                run_id: ev_run_id,
                                check_id,
                                runner_backend,
                                worker_id,
                                queue_wait_ms,
                                started_at_iso,
                            } => {
                                let check_name = format!("{check_prefix} / {step_id}");
                                let cmd_line = spec_opt
                                    .as_ref()
                                    .map(|s| {
                                        super::sticky_comment::sanitize_code_cell(
                                            &self
                                                .engine
                                                .redact_str(&format_step_command_preview(s, 240)),
                                        )
                                    })
                                    .unwrap_or_else(|| "-".to_string());
                                let step_id_safe = super::sticky_comment::sanitize_code_cell(
                                    &self.engine.redact_str(&step_id),
                                );
                                let backend_safe = super::sticky_comment::sanitize_code_cell(
                                    &self.engine.redact_str(&runner_backend),
                                );
                                let worker_safe = super::sticky_comment::sanitize_code_cell(
                                    &self.engine.redact_str(&worker_id),
                                );
                                let (title, summary) = if !worker_id.is_empty() {
                                    (
                                        truncate(
                                            &format!("Running on {worker_id} ({runner_backend})..."),
                                            255,
                                        ),
                                        format!(
                                            "Executing `{step_id_safe}` on `{worker_safe}` (`{backend_safe}`)...\n\n- **Worker:** `{worker_safe}`\n- **Queue Wait:** `{queue_wait_ms} ms`\n- **Command:** `{cmd_line}`"
                                        ),
                                    )
                                } else {
                                    (
                                        truncate(&format!("Running on {runner_backend}..."), 255),
                                        format!(
                                            "Executing `{step_id_safe}` on `{backend_safe}`...\n\n- **Queue Wait:** `{queue_wait_ms} ms`\n- **Command:** `{cmd_line}`"
                                        ),
                                    )
                                };
                                let output = serde_json::json!({
                                    "title": title,
                                    "summary": summary,
                                });
                                let durl =
                                    self.details_url_for(ev_run_id.as_deref(), Some(&step_id));
                                let _ = self
                                    .patch_check_run_ext(
                                        repo,
                                        CheckRunPatch {
                                            check_id,
                                            check_name: &check_name,
                                            status: "in_progress",
                                            conclusion: None,
                                            details_url: durl.as_deref(),
                                            started_at: Some(started_at_iso.as_str()),
                                            output,
                                        },
                                    )
                                    .await;
                                LiveUpdateResult {
                                    step_id,
                                    finished_url: None,
                                    finished_completed: false,
                                    cached_log: None,
                                }
                            }
                            LiveStepEvent::Finished {
                                step_id,
                                run_id: ev_run_id,
                                summary,
                                diag,
                                existing_check,
                                started_at_iso,
                            } => {
                                let check_name = format!("{check_prefix} / {step_id}");
                                let clean_log =
                                    self.read_clean_cas_log(&summary.raw_log_cas_hash).await;
                                let cached_log =
                                    cache_entry_for_cas_log(&summary.raw_log_cas_hash, &clean_log);
                                let (conclusion, output) = build_completed_step_payload(
                                    &summary,
                                    spec_opt.as_ref(),
                                    diag.as_deref(),
                                    &clean_log,
                                    &|s| self.engine.redact_str(s),
                                );
                                let durl =
                                    self.details_url_for(ev_run_id.as_deref(), Some(&step_id));
                                let mut finished_url = None;
                                let mut finished_completed = false;
                                if let Some((check_id, prev_url)) = existing_check {
                                    match self
                                        .patch_check_run_ext(
                                            repo,
                                            CheckRunPatch {
                                                check_id,
                                                check_name: &check_name,
                                                status: "completed",
                                                conclusion: Some(conclusion),
                                                details_url: durl.as_deref(),
                                                started_at: started_at_iso.as_deref(),
                                                output: output.clone(),
                                            },
                                        )
                                        .await
                                    {
                                        Ok(maybe_url) => {
                                            finished_url =
                                                Some(maybe_url.or(prev_url).unwrap_or_default());
                                            finished_completed = true;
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
                                                finished_url =
                                                    Some(maybe_url.unwrap_or_default());
                                                finished_completed = true;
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
                                    finished_url = Some(maybe_url.unwrap_or_default());
                                    finished_completed = true;
                                }
                                LiveUpdateResult {
                                    step_id,
                                    finished_url,
                                    finished_completed,
                                    cached_log,
                                }
                            }
                        }
                    }));
                }

                if ev_closed && in_flight.is_empty() && ready_steps.is_empty() {
                    break;
                }

                tokio::select! {
                    maybe_ev = ev_rx.recv(), if !ev_closed => {
                        let Some(ev) = maybe_ev else {
                            ev_closed = true;
                            continue;
                        };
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
                                    enqueue(
                                        queued.step_id.clone(),
                                        LiveStepEvent::Queued {
                                            step_id: queued.step_id,
                                            run_id: run_id.clone(),
                                            check_id: *check_id,
                                            concurrency_group: queued.concurrency_group,
                                            queue_position: queued.queue_position,
                                            reason: queued.reason,
                                        },
                                        &mut pending_by_step,
                                        &mut ready_steps,
                                        &in_flight_steps,
                                    );
                                }
                            }
                            Some(crate::engine::pb::run_event::Payload::StepStarted(started)) => {
                                started_steps.insert(started.step_id.clone());
                                let started_ts_ms = if ev.timestamp_unix_ms > 0 {
                                    ev.timestamp_unix_ms
                                } else {
                                    sumex_core::cas::unix_now_ms()
                                };
                                let started_at_iso =
                                    sumex_policy::slsa::format_rfc3339_utc_ms(started_ts_ms);
                                started_at_by_step
                                    .insert(started.step_id.clone(), started_at_iso.clone());
                                if let Some((check_id, _)) = step_checks.get(&started.step_id) {
                                    enqueue(
                                        started.step_id.clone(),
                                        LiveStepEvent::Started {
                                            step_id: started.step_id,
                                            run_id: run_id.clone(),
                                            check_id: *check_id,
                                            runner_backend: started.runner_backend,
                                            worker_id: started.worker_id,
                                            queue_wait_ms: started.queue_wait_ms,
                                            started_at_iso,
                                        },
                                        &mut pending_by_step,
                                        &mut ready_steps,
                                        &in_flight_steps,
                                    );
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
                                let diag = step_diags.get(&sid).cloned().map(Box::new);
                                let existing_check = step_checks.get(&sid).cloned();
                                let started_at_iso = started_at_by_step.get(&sid).cloned();
                                enqueue(
                                    sid,
                                    LiveStepEvent::Finished {
                                        step_id: summary.step_id.clone(),
                                        run_id: run_id.clone(),
                                        summary: Box::new(summary),
                                        diag,
                                        existing_check,
                                        started_at_iso,
                                    },
                                    &mut pending_by_step,
                                    &mut ready_steps,
                                    &in_flight_steps,
                                );
                            }
                            _ => {}
                        }
                    }
                    Some(done) = in_flight.next(), if !in_flight.is_empty() => {
                        in_flight_steps.remove(&done.step_id);
                        if let Some((hash, text)) = done.cached_log {
                            step_logs.insert(hash, text);
                        }
                        if let Some(url) = done.finished_url {
                            step_urls.insert(done.step_id.clone(), url);
                        }
                        if done.finished_completed {
                            completed_steps.insert(done.step_id.clone());
                        }
                        if pending_by_step.get(&done.step_id).is_some_and(|q| !q.is_empty()) {
                            ready_steps.push_back(done.step_id);
                        }
                    }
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
        struct ReconcileResult {
            sid: String,
            maybe_url: Option<String>,
            resolved: bool,
            fetched_cache: Option<(String, String)>,
        }
        struct ReconcileItem {
            sid: String,
            check_id: u64,
            prev_url: Option<String>,
            cached_log_opt: Option<String>,
            started_at_iso: Option<String>,
        }
        let mut unresolved_checks = Vec::new();
        let reconcile_items: Vec<ReconcileItem> = step_checks
            .iter()
            .filter(|(sid, _)| !completed_steps.contains(sid.as_str()))
            .map(|(sid, (check_id, prev_url))| {
                let cached_log_opt = finished_steps_by_id
                    .get(sid.as_str())
                    .and_then(|s| step_logs.get(&s.raw_log_cas_hash).cloned());
                let started_at_iso = started_at_by_step.get(sid.as_str()).cloned();
                ReconcileItem {
                    sid: sid.clone(),
                    check_id: *check_id,
                    prev_url: prev_url.clone(),
                    cached_log_opt,
                    started_at_iso,
                }
            })
            .collect();
        if !reconcile_items.is_empty() {
            let run_id_ref = run_id.as_deref();
            let results: Vec<ReconcileResult> = futures::stream::iter(reconcile_items)
                .map(
                    |ReconcileItem {
                         sid,
                         check_id,
                         prev_url,
                         cached_log_opt,
                         started_at_iso,
                     }| {
                        let check_name = format!("{check_prefix} / {sid}");
                        let durl = self.details_url_for(run_id_ref, Some(&sid));
                        let finished_step = finished_steps_by_id.get(sid.as_str()).copied();
                        let diag_opt = diags_by_step
                            .get(sid.as_str())
                            .copied()
                            .or_else(|| step_diags.get(&sid));
                        let spec_opt = spec_by_id.get(&sid);
                        let redacted_runner_err_ref = redacted_runner_err.as_deref();
                        async move {
                            let mut fetched_cache = None;
                            let (conclusion, output) = if let Some(step) = finished_step {
                                let summary = crate::engine::step_to_pb(step);
                                let clean_log = match cached_log_opt {
                                    Some(log) => log,
                                    None => {
                                        let loaded =
                                            self.read_clean_cas_log(&step.raw_log_cas_hash).await;
                                        fetched_cache = cache_entry_for_cas_log(
                                            &step.raw_log_cas_hash,
                                            &loaded,
                                        );
                                        loaded
                                    }
                                };
                                build_completed_step_payload(
                                    &summary,
                                    spec_opt,
                                    diag_opt,
                                    &clean_log,
                                    &|s| self.engine.redact_str(s),
                                )
                            } else {
                                let out = if timed_out_step == Some(sid.as_str())
                                    && let Some(full_err) = redacted_runner_err_ref
                                {
                                    let header = error_header_line(full_err);
                                    serde_json::json!({
                                        "title": truncate(&format!("Timed Out — {sid}"), 255),
                                        "summary": truncate(header, 500),
                                        "text": format_timed_out_step_check_text(full_err),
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
                                        check_id,
                                        check_name: &check_name,
                                        status: "completed",
                                        conclusion: Some(conclusion),
                                        details_url: durl.as_deref(),
                                        started_at: started_at_iso.as_deref(),
                                        output: output.clone(),
                                    },
                                )
                                .await
                            {
                                Ok(maybe_url) => ReconcileResult {
                                    sid,
                                    maybe_url: Some(maybe_url.or(prev_url).unwrap_or_default()),
                                    resolved: true,
                                    fetched_cache,
                                },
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
                                        Ok((_, maybe_url)) => ReconcileResult {
                                            sid,
                                            maybe_url: Some(maybe_url.unwrap_or_default()),
                                            resolved: true,
                                            fetched_cache,
                                        },
                                        Err(_) => ReconcileResult {
                                            sid,
                                            maybe_url: None,
                                            resolved: false,
                                            fetched_cache,
                                        },
                                    }
                                }
                                Err(_) => ReconcileResult {
                                    sid,
                                    maybe_url: None,
                                    resolved: false,
                                    fetched_cache,
                                },
                            }
                        }
                    },
                )
                .buffer_unordered(MAX_CONCURRENT_CHECK_RUN_UPDATES)
                .collect()
                .await;
            for item in results {
                if let Some((hash, text)) = item.fetched_cache {
                    step_logs.insert(hash, text);
                }
                if item.resolved {
                    if let Some(url) = item.maybe_url {
                        step_urls.insert(item.sid.clone(), url);
                    }
                    completed_steps.insert(item.sid);
                } else {
                    unresolved_checks.push(item.sid);
                }
            }
        }
        if let Ok(ref r) = run_res
            && !step_checks.is_empty()
        {
            struct DynamicCheckItem {
                step: crate::engine::RunStepResult,
                cached_log: Option<String>,
                diag: Option<sumex_distill::DistilledDiagnostics>,
                spec: Option<sumex_core::StepSpec>,
            }
            struct DynamicCheckResult {
                sid: String,
                url: Option<String>,
                fetched_cache: Option<(String, String)>,
            }
            let dynamic_items: Vec<DynamicCheckItem> = r
                .steps
                .iter()
                .filter(|step| {
                    !step_checks.contains_key(&step.step_id)
                        && !completed_steps.contains(&step.step_id)
                })
                .map(|step| DynamicCheckItem {
                    step: step.clone(),
                    cached_log: step_logs.get(&step.raw_log_cas_hash).cloned(),
                    diag: diags_by_step
                        .get(step.step_id.as_str())
                        .copied()
                        .cloned()
                        .or_else(|| step_diags.get(&step.step_id).cloned()),
                    spec: spec_by_id.get(&step.step_id).cloned(),
                })
                .collect();
            if !dynamic_items.is_empty() {
                let run_id_ref = run_id.as_deref();
                let dyn_results: Vec<DynamicCheckResult> = futures::stream::iter(dynamic_items)
                    .map(|item| {
                        let sid = item.step.step_id.clone();
                        let check_name = format!("{check_prefix} / {sid}");
                        let durl = self.details_url_for(run_id_ref, Some(&sid));
                        let summary = crate::engine::step_to_pb(&item.step);
                        async move {
                            let mut fetched_cache = None;
                            let clean_log = match item.cached_log {
                                Some(log) => log,
                                None => {
                                    let loaded =
                                        self.read_clean_cas_log(&item.step.raw_log_cas_hash).await;
                                    fetched_cache = cache_entry_for_cas_log(
                                        &item.step.raw_log_cas_hash,
                                        &loaded,
                                    );
                                    loaded
                                }
                            };
                            let (conclusion, output) = build_completed_step_payload(
                                &summary,
                                item.spec.as_ref(),
                                item.diag.as_ref(),
                                &clean_log,
                                &|s| self.engine.redact_str(s),
                            );
                            let url = self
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
                                .ok()
                                .map(|(_, maybe_url)| maybe_url.unwrap_or_default());
                            DynamicCheckResult {
                                sid,
                                url,
                                fetched_cache,
                            }
                        }
                    })
                    .buffer_unordered(MAX_CONCURRENT_CHECK_RUN_UPDATES)
                    .collect()
                    .await;
                for item in dyn_results {
                    if let Some((hash, text)) = item.fetched_cache {
                        step_logs.insert(hash, text);
                    }
                    if let Some(url) = item.url {
                        step_urls.insert(item.sid.clone(), url);
                        completed_steps.insert(item.sid);
                    }
                }
            }
        }

        (
            run_res,
            StepChecksOutcome {
                step_urls,
                unresolved_checks,
                step_logs,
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
                        started_at: None,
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

    pub(super) async fn complete_res_check_run_with_posted_steps(
        &self,
        params: RunCheckCompletion<'_>,
    ) -> Result<Option<String>> {
        let (conclusion, title, base_summary) = check_run_verdict_for_run(params.res);
        let queue_status = {
            let (active, merged, rejected) = {
                let mq = self
                    .engine
                    .merge_queue
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                mq.snapshot()
            };
            super::sticky_comment::merge_queue_item_status_label(
                &params.res.run_id,
                &active,
                &merged,
                &rejected,
            )
        };
        let summary = match queue_status {
            Some(st) => format!("{base_summary} | Merge Queue: {st}"),
            None => base_summary,
        };
        let remaining_diags: Vec<_> = params
            .res
            .diagnostics
            .iter()
            .filter(|r| !params.posted_step_ids.contains(&r.step_id))
            .cloned()
            .collect();
        let advisory_failed_ids: HashSet<&str> = params
            .res
            .steps
            .iter()
            .filter(|s| is_advisory_failed_step(s))
            .map(|s| s.step_id.as_str())
            .collect();
        let mut annotations = Vec::new();
        for report in &remaining_diags {
            let mut report_anns =
                build_check_run_annotations_with_redactor(std::slice::from_ref(report), &|s| {
                    self.engine.redact_str(s)
                });
            if advisory_failed_ids.contains(report.step_id.as_str()) {
                downgrade_advisory_annotations(&mut report_anns);
            }
            for ann in report_anns {
                if annotations.len() >= 50 {
                    break;
                }
                annotations.push(ann);
            }
            if annotations.len() >= 50 {
                break;
            }
        }
        let mut output = serde_json::json!({
            "title": truncate(&title, 255),
            "summary": truncate(&summary, 60000),
            "text": super::sticky_comment::compact_markdown_for_limit(params.evidence_md, 60_000),
        });
        if !annotations.is_empty()
            && let Some(obj) = output.as_object_mut()
        {
            obj.insert(
                "annotations".to_string(),
                serde_json::Value::Array(annotations),
            );
        }
        let durl = self.details_url_for(Some(&params.res.run_id), None);
        self.complete_check_run_inner(CompleteCheckRunParams {
            repo: params.repo,
            check_name: params.check_name,
            sha: params.sha,
            check_run_id: params.check_run_id,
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
                .map(|v| {
                    format!(
                        "- `{}`",
                        super::sticky_comment::sanitize_code_cell(&self.engine.redact_str(v))
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let contributors_md = if res.policy.blast_radius_contributors.is_empty() {
            String::new()
        } else {
            let items = res
                .policy
                .blast_radius_contributors
                .iter()
                .map(|c| {
                    format!(
                        "  - `{}`",
                        super::sticky_comment::sanitize_code_cell(&self.engine.redact_str(c))
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            format!("- **Blast Radius Contributors:**\n{items}\n")
        };
        let review_addendum =
            super::review_synthesis::render_policy_review_addendum(res, semantic_diff);
        let text = format!(
            "### Sumex Policy Verdict\n\n- **Decision:** `{}`\n- **Risk Level:** `{}`\n- **Blast Radius:** `{:.2}`\n{contributors_md}{review_addendum}- **Violations:**\n{violations_md}\n",
            res.policy.decision.as_str(),
            res.policy.risk_level.as_str(),
            res.policy.blast_radius_score
        );
        let redacted_summary = self.engine.redact_str(&summary);
        let output = serde_json::json!({
            "title": truncate(&title, 255),
            "summary": truncate(&redacted_summary, 60000),
            "text": truncate(&text, 60000),
        });
        let existing_policy_id = self
            .list_in_flight_check_runs(repo, sha)
            .await
            .get("Sumex Policy")
            .and_then(|list| list.iter().max_by_key(|c| c.id).map(|c| c.id));
        if let Some(check_id) = existing_policy_id {
            let patch_url = format!(
                "{}/repos/{repo}/check-runs/{check_id}",
                self.config.api_base_url.trim_end_matches('/')
            );
            let mut patch_body = serde_json::json!({
                "status": "completed",
                "conclusion": conclusion,
                "output": output,
            });
            if let Some(url) = durl.as_deref()
                && let Some(obj) = patch_body.as_object_mut()
            {
                obj.insert(
                    "details_url".to_string(),
                    serde_json::Value::String(url.to_string()),
                );
            }
            if self
                .send_check_run_write(
                    repo,
                    reqwest::Method::PATCH,
                    &patch_url,
                    &patch_body,
                    "Sumex Policy",
                )
                .await
                .is_ok()
            {
                return;
            }
        }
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
                .patch_check_run_with_attempts(
                    params.repo,
                    CheckRunPatch {
                        check_id: id,
                        check_name: params.check_name,
                        status: "completed",
                        conclusion: Some(params.conclusion),
                        details_url: params.details_url,
                        started_at: None,
                        output: params.output.clone(),
                    },
                    MAX_TERMINAL_CHECK_RUN_WRITE_ATTEMPTS,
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
            .create_check_run_with_attempts(
                CreateCheckRunParams {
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
                },
                MAX_TERMINAL_CHECK_RUN_WRITE_ATTEMPTS,
            )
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
