// SPDX-License-Identifier: Apache-2.0

use super::snippet::cap_utf8_bytes;
use super::{CompressionStats, DistilledDiagnostics};
use serde::Serialize;

/// Approximate token count using the 4-byte-per-token ceiling heuristic.
pub fn estimate_tokens(bytes: usize) -> usize {
    bytes.div_ceil(4)
}

fn serialized_len<T: Serialize>(value: &T) -> usize {
    serde_json::to_string(value).map(|s| s.len()).unwrap_or(0)
}

pub(super) fn refresh_compression_stats(report: &mut DistilledDiagnostics) {
    let raw_bytes = report.compression.raw_bytes;
    let distilled_bytes = serialized_len(report);
    let ratio = if raw_bytes > 0 {
        (1.0 - (distilled_bytes as f64 / raw_bytes as f64)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    report.compression = CompressionStats {
        raw_bytes,
        distilled_bytes,
        compression_ratio: (ratio * 1000.0).round() / 1000.0,
        estimated_tokens_saved: raw_bytes.saturating_sub(distilled_bytes) / 4,
    };
}

fn shrink_single_diagnostic_message(report: &mut DistilledDiagnostics, max_bytes: usize) {
    while serialized_len(report) > max_bytes {
        let current_len = report.diagnostics.first().map_or(0, |d| d.message.len());
        if current_len == 0 {
            break;
        }
        let excess = serialized_len(report).saturating_sub(max_bytes);
        let next_len = current_len.saturating_sub(excess.max(1));
        if let Some(diag) = report.diagnostics.first_mut() {
            diag.message = cap_utf8_bytes(&diag.message, next_len);
        }
        if next_len == 0 {
            break;
        }
    }
}

fn fit_single_diagnostic_report(report: &mut DistilledDiagnostics, max_bytes: usize) {
    if serialized_len(report) <= max_bytes {
        return;
    }
    if let Some(diag) = report.diagnostics.first_mut()
        && !diag.clean_stack_trace.is_empty()
    {
        diag.clean_stack_trace.clear();
    }
    if serialized_len(report) <= max_bytes {
        return;
    }
    if let Some(diag) = report.diagnostics.first_mut()
        && diag.ast_context.is_some()
    {
        diag.ast_context = None;
    }
    if serialized_len(report) <= max_bytes {
        return;
    }
    if let Some(diag) = report.diagnostics.first_mut()
        && diag.hint.is_some()
    {
        diag.hint = None;
    }
    if serialized_len(report) <= max_bytes {
        return;
    }
    shrink_single_diagnostic_message(report, max_bytes);
    if serialized_len(report) > max_bytes && !report.diagnostics.is_empty() {
        report.diagnostics.pop();
        report.truncated_count = report.truncated_count.saturating_add(1);
    }
}

/// Progressively trims `report` so its serialized JSON stays within `max_tokens * 4` bytes
/// whenever feasible, updating `truncated_count` and `compression` stats accordingly.
pub fn apply_token_budget(report: &mut DistilledDiagnostics, max_tokens: usize) {
    if max_tokens == 0 {
        report.truncated_count = report
            .truncated_count
            .saturating_add(report.diagnostics.len());
        report.diagnostics.clear();
        refresh_compression_stats(report);
        return;
    }
    let max_bytes = max_tokens.saturating_mul(4);
    while report.diagnostics.len() > 1 && serialized_len(report) > max_bytes {
        report.diagnostics.pop();
        report.truncated_count = report.truncated_count.saturating_add(1);
    }
    if report.diagnostics.len() == 1 && serialized_len(report) > max_bytes {
        fit_single_diagnostic_report(report, max_bytes);
    }
    refresh_compression_stats(report);
}

/// Applies an aggregate `max_tokens` budget (4 bytes/token) across multiple step diagnostic reports.
pub fn apply_token_budget_to_reports(reports: &mut Vec<DistilledDiagnostics>, max_tokens: usize) {
    if max_tokens == 0 {
        reports.clear();
        return;
    }
    let max_bytes = max_tokens.saturating_mul(4);
    while reports.len() > 1 && serialized_len(reports) > max_bytes {
        let popped_diag = reports.last_mut().and_then(|last| {
            let item = last.diagnostics.pop()?;
            last.truncated_count = last.truncated_count.saturating_add(1);
            Some(item)
        });
        if popped_diag.is_none() {
            reports.pop();
        }
    }
    if reports.len() == 1 && serialized_len(reports) > max_bytes {
        let inner_bytes = max_bytes.saturating_sub(2);
        if let Some(only) = reports.first_mut() {
            let inner_tokens = inner_bytes / 4;
            apply_token_budget(only, inner_tokens);
        }
    }
    for report in reports.iter_mut() {
        refresh_compression_stats(report);
    }
}
