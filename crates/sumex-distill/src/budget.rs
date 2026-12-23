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
    let denom = raw_bytes.max(1) as f64;
    let ratio = (1.0 - (distilled_bytes as f64 / denom)).clamp(0.0, 1.0);
    report.compression = CompressionStats {
        raw_bytes,
        distilled_bytes,
        compression_ratio: (ratio * 1000.0).round() / 1000.0,
        estimated_tokens_saved: raw_bytes.saturating_sub(distilled_bytes) / 4,
    };
}

fn shrink_single_diagnostic_message(report: &mut DistilledDiagnostics, max_bytes: usize) {
    for _ in 0..32 {
        let cur = serialized_len(report);
        if cur <= max_bytes {
            break;
        }
        let current_len = report.diagnostics.first().map_or(0, |d| d.message.len());
        if current_len == 0 {
            break;
        }
        let excess = cur.saturating_sub(max_bytes);
        let next_len = current_len.saturating_sub(excess.max(1));
        if let Some(diag) = report.diagnostics.first_mut() {
            diag.message = cap_utf8_bytes(&diag.message, next_len);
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

fn apply_byte_budget(report: &mut DistilledDiagnostics, max_bytes: usize) {
    while report.diagnostics.len() > 1 && serialized_len(report) > max_bytes {
        report.diagnostics.pop();
        report.truncated_count = report.truncated_count.saturating_add(1);
    }
    if report.diagnostics.len() == 1 {
        fit_single_diagnostic_report(report, max_bytes);
    }
    refresh_compression_stats(report);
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
    apply_byte_budget(report, max_tokens.saturating_mul(4));
}

pub(super) fn strip_one_bulky_field(reports: &mut [DistilledDiagnostics]) -> bool {
    // Strip clean_stack_trace -> ast_context -> hint from the largest report that has one.
    let mut ranked: Vec<(usize, usize)> = reports
        .iter()
        .enumerate()
        .map(|(idx, r)| (idx, serialized_len(r)))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));

    for pass in 0..3u8 {
        for &(idx, _) in &ranked {
            let Some(rep) = reports.get_mut(idx) else {
                continue;
            };
            let Some(diag) = rep.diagnostics.last_mut() else {
                continue;
            };
            match pass {
                0 if !diag.clean_stack_trace.is_empty() => {
                    diag.clean_stack_trace.clear();
                    return true;
                }
                1 if diag.ast_context.is_some() => {
                    diag.ast_context = None;
                    return true;
                }
                2 if diag.hint.is_some() => {
                    diag.hint = None;
                    return true;
                }
                _ => {}
            }
        }
    }
    false
}

/// Applies an aggregate `max_tokens` budget (4 bytes/token) across multiple step diagnostic reports,
/// balancing multi-diagnostic trimming and optional-field compaction before dropping any step report.
pub fn apply_token_budget_to_reports(reports: &mut Vec<DistilledDiagnostics>, max_tokens: usize) {
    if max_tokens == 0 {
        reports.clear();
        return;
    }
    let max_bytes = max_tokens.saturating_mul(4);

    // Phase 1: trim reports with >1 diagnostic fairly (always shrinking the longest first).
    while serialized_len(reports) > max_bytes {
        let next_idx = reports
            .iter()
            .enumerate()
            .filter(|(_, r)| r.diagnostics.len() > 1)
            .max_by_key(|(_, r)| r.diagnostics.len())
            .map(|(idx, _)| idx);
        let Some(idx) = next_idx else {
            break;
        };
        if let Some(rep) = reports.get_mut(idx) {
            rep.diagnostics.pop();
            rep.truncated_count = rep.truncated_count.saturating_add(1);
        }
    }

    // Phase 2: strip bulky optional fields from the largest remaining report before dropping any step.
    for _ in 0..reports.len().saturating_mul(3) {
        if serialized_len(reports) <= max_bytes || !strip_one_bulky_field(reports) {
            break;
        }
    }

    // Phase 3: fallback drop from the tail if still over budget.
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
    if reports.len() == 1
        && let Some(only) = reports.first_mut()
    {
        apply_byte_budget(only, max_bytes.saturating_sub(2));
    }
    for report in reports.iter_mut() {
        refresh_compression_stats(report);
    }
}
