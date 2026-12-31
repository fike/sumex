// SPDX-License-Identifier: Apache-2.0

use super::GitHubPoller;
use super::api::{PaginatedFetch, is_rate_limit_response};
use super::auth::SumexBotIdentity;
use super::checks::{
    append_diagnostics_markdown, build_overall_failure_desc, fenced_code_block,
    tail_non_empty_lines, truncate, truncate_tail_utf8, utf8_prefix,
};
use super::git_mirror::validate_repo_slug;
use anyhow::Result;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tracing::warn;

pub(super) const MAX_PR_COMMENT_CHARS: usize = 65_536;
pub(super) const MAX_STICKY_HISTORY_ENTRIES: usize = 10;

pub(super) const STICKY_EVIDENCE_MARKER: &str = "<!-- sumex-ci-evidence -->";
pub(super) const STICKY_ON_DEMAND_MARKER: &str = "<!-- sumex-ci-ondemand -->";
pub(super) const STICKY_HEAD_PREFIX: &str = "<!-- sumex-ci-head:v1:";
pub(super) const STICKY_HISTORY_START: &str = "<!-- sumex-ci-history:start -->";
pub(super) const STICKY_HISTORY_END: &str = "<!-- sumex-ci-history:end -->";

pub(super) fn is_sumex_comment_marker_body(body: &str) -> bool {
    body.contains(STICKY_EVIDENCE_MARKER) || body.contains(STICKY_ON_DEMAND_MARKER)
}

pub(super) fn is_sumex_authored_comment_with_marker(
    comment: &serde_json::Value,
    identity: Option<&SumexBotIdentity>,
    is_app_auth: bool,
    marker: &str,
) -> bool {
    let Some(body) = comment.get("body").and_then(|b| b.as_str()) else {
        return false;
    };
    if !body.contains(marker) {
        return false;
    }
    let comment_app_id = comment
        .get("performed_via_github_app")
        .and_then(|a| a.get("id"))
        .and_then(|v| v.as_u64());
    let comment_app_slug = comment
        .get("performed_via_github_app")
        .and_then(|a| a.get("slug"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    let user_obj = comment.get("user").filter(|v| !v.is_null());
    let user_login = user_obj
        .and_then(|u| u.get("login"))
        .and_then(|l| l.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    let user_type = user_obj
        .and_then(|u| u.get("type"))
        .and_then(|t| t.as_str())
        .map(|s| s.trim().to_ascii_lowercase());

    if let Some(id) = identity {
        if let (Some(expected_app), Some(actual_app)) = (id.app_id, comment_app_id)
            && expected_app == actual_app
        {
            return true;
        }
        if let Some(slug) = &comment_app_slug
            && id
                .logins
                .iter()
                .any(|l| l == slug || l == &format!("{slug}[bot]"))
        {
            return true;
        }
        if let Some(login) = &user_login {
            if !id.logins.is_empty() {
                return id.logins.iter().any(|l| l == login);
            }
            if is_app_auth {
                return user_type.as_deref() == Some("bot") || login.ends_with("[bot]");
            }
        }
    }

    if is_app_auth && let Some(login) = &user_login {
        return (user_type.as_deref() == Some("bot") || login.ends_with("[bot]"))
            && body.trim_start().starts_with(marker);
    }

    user_login.is_none() || (identity.is_none() && body.trim_start().starts_with(marker))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct StickyRunEntry {
    pub(super) commit_sha: String,
    pub(super) state: String,
    pub(super) policy: String,
    pub(super) summary: String,
    pub(super) duration: String,
    pub(super) run_id: String,
}

pub(super) fn sticky_entry_for_run_result(res: &crate::engine::RunResult) -> StickyRunEntry {
    let short_commit = utf8_prefix(&res.base_commit, 12);
    let summary = if res.state == "PASSED" {
        let advisory_warnings = res
            .steps
            .iter()
            .filter(|s| super::checks::is_advisory_failed_step(s))
            .count();
        let passed_count = res.steps.iter().filter(|s| s.state == "PASSED").count();
        let advisory_suffix = if advisory_warnings > 0 {
            format!(", {advisory_warnings} advisory warning(s)")
        } else {
            String::new()
        };
        if res.policy.decision == sumex_policy::PolicyDecision::HumanReviewRequired {
            if res.policy.violations.is_empty() {
                format!(
                    "Human review required ({} risk){advisory_suffix}",
                    res.policy.risk_level.as_str()
                )
            } else {
                format!(
                    "Human review required: {}{advisory_suffix}",
                    res.policy.violations.join(", ")
                )
            }
        } else {
            format!("{passed_count} step(s) passed{advisory_suffix}")
        }
    } else if res.state == "BLOCKED_BY_POLICY" {
        if res.policy.violations.is_empty() {
            "Blocked by policy".to_string()
        } else {
            res.policy.violations.join(", ")
        }
    } else {
        build_overall_failure_desc(res)
    };
    StickyRunEntry {
        commit_sha: short_commit.to_string(),
        state: res.state.clone(),
        policy: res.policy.decision.as_str().to_string(),
        summary: truncate(&summary, 140),
        duration: format!("{} ms", res.patch_to_feedback_ms),
        run_id: res.run_id.clone(),
    }
}

pub(super) fn encode_sticky_head_tag(entry: &StickyRunEntry) -> String {
    use base64::Engine as _;
    let json = serde_json::to_vec(entry).unwrap_or_default();
    let encoded = base64::engine::general_purpose::STANDARD.encode(json);
    format!("{STICKY_HEAD_PREFIX}{encoded} -->")
}

pub(super) fn strip_history_block(body: &str) -> &str {
    if let Some(start) = body.rfind(STICKY_HISTORY_START)
        && let Some(tail) = body.get(start..)
        && tail.contains(STICKY_HISTORY_END)
    {
        return body.get(..start).unwrap_or("").trim_end();
    }
    body
}

pub(super) fn strip_markdown_code(raw: &str) -> String {
    raw.trim().trim_matches('`').trim().to_string()
}

pub(super) fn extract_state_token(cell: &str) -> String {
    if let Some((_, after_open)) = cell.split_once('`')
        && let Some((inside, _)) = after_open.split_once('`')
    {
        return inside.trim().to_string();
    }
    cell.split_whitespace()
        .find(|w| w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or("UNKNOWN")
        .to_string()
}

pub(super) fn parse_sticky_head_entry(comment_body: &str) -> Option<StickyRunEntry> {
    use base64::Engine as _;
    let head_part = strip_history_block(comment_body);
    for line in head_part.lines().take(6) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(STICKY_HEAD_PREFIX)
            && let Some(b64) = rest.strip_suffix("-->").map(str::trim)
            && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64)
            && let Ok(entry) = serde_json::from_slice::<StickyRunEntry>(&bytes)
        {
            return Some(entry);
        }
    }

    // Fallback parser for legacy or synthetic sticky comments lacking `sumex-ci-head` metadata.
    let mut state: Option<String> = None;
    let mut commit_sha: Option<String> = None;
    let mut run_id: Option<String> = None;
    let mut policy: Option<String> = None;
    for line in head_part.lines() {
        let trimmed = line.trim();
        if state.is_none()
            && trimmed.starts_with("### ")
            && let Some((_, after_open)) = trimmed.rsplit_once("(`")
            && let Some((inside, _)) = after_open.split_once("`)")
        {
            state = Some(inside.trim().to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("- **Run ID:**")
            && let Some(val) = rest.split('`').nth(1)
        {
            run_id = Some(val.trim().to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("- **Commit:**")
            && let Some(val) = rest.split('`').nth(1)
        {
            commit_sha = Some(val.trim().to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("- **Policy:**")
            && let Some(val) = rest.split('`').nth(1)
        {
            policy = Some(val.trim().to_string());
        }
    }
    let parsed_state = state?;
    Some(StickyRunEntry {
        commit_sha: commit_sha.unwrap_or_else(|| "unknown".into()),
        summary: parsed_state.clone(),
        state: parsed_state,
        policy: policy.unwrap_or_else(|| "-".into()),
        duration: "-".into(),
        run_id: run_id.unwrap_or_else(|| "-".into()),
    })
}

pub(super) fn split_unescaped_pipes(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '|' {
            cells.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    cells.push(current);
    cells
}

pub(super) fn parse_sticky_history(comment_body: &str) -> Vec<StickyRunEntry> {
    let Some((_, after_start)) = comment_body.rsplit_once(STICKY_HISTORY_START) else {
        return Vec::new();
    };
    let Some((section, _)) = after_start.split_once(STICKY_HISTORY_END) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in section.lines() {
        let trimmed = line.trim();
        if !(trimmed.starts_with('|') && trimmed.ends_with('|')) {
            continue;
        }
        let cells = split_unescaped_pipes(trimmed);
        let [c0, c1, c2, c3, c4, c5, ..] = cells.as_slice() else {
            continue;
        };
        let c0 = c0.trim();
        if c0 == "Commit" || c0.starts_with(":---") || c0.starts_with("---") {
            continue;
        }
        entries.push(StickyRunEntry {
            commit_sha: strip_markdown_code(c0),
            state: extract_state_token(c1.trim()),
            policy: strip_markdown_code(c2.trim()),
            summary: unescape_table_cell(c3.trim()),
            duration: strip_markdown_code(c4.trim()),
            run_id: strip_markdown_code(c5.trim()),
        });
    }
    entries
}

pub(super) fn neutralize_sticky_markers(raw: &str) -> String {
    raw.replace("<!-- sumex-ci-", "<! -- sumex-ci-")
}

pub(super) fn escape_table_cell(raw: &str) -> String {
    let collapsed = raw
        .replace(['\r', '\n', '\t'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::with_capacity(collapsed.len());
    for ch in collapsed.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(super) fn unescape_table_cell(escaped: &str) -> String {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.peek().copied() {
                Some(next) if matches!(next, '\\' | '|' | '`' | '[' | ']') => {
                    chars.next();
                    out.push(next);
                }
                _ => out.push('\\'),
            }
        } else if ch == '&' {
            let rest: String = chars.clone().take(4).collect();
            if rest.starts_with("lt;") {
                for _ in 0..3 {
                    chars.next();
                }
                out.push('<');
            } else if rest.starts_with("gt;") {
                for _ in 0..3 {
                    chars.next();
                }
                out.push('>');
            } else if rest == "amp;" {
                for _ in 0..4 {
                    chars.next();
                }
                out.push('&');
            } else {
                out.push('&');
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub(super) fn sanitize_code_cell(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' | '|' | '`' => ' ',
            '<' => '(',
            '>' => ')',
            _ => c,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn render_sticky_history_block(entries: &[StickyRunEntry]) -> String {
    let mut out = String::new();
    out.push_str(STICKY_HISTORY_START);
    out.push('\n');
    out.push_str("<details>\n");
    out.push_str(&format!(
        "<summary>📜 Previous runs ({})</summary>\n\n",
        entries.len()
    ));
    out.push_str("| Commit | State | Policy | Summary / Error | Duration | Run ID |\n");
    out.push_str("| :--- | :--- | :--- | :--- | ---: | :--- |\n");
    for e in entries {
        let commit = sanitize_code_cell(&e.commit_sha);
        let state = sanitize_code_cell(&e.state);
        let policy = sanitize_code_cell(&e.policy);
        let summary = escape_table_cell(&e.summary);
        let duration = sanitize_code_cell(&e.duration);
        let run_id = sanitize_code_cell(&e.run_id);
        let state_badge = match state.as_str() {
            "PASSED"
                if matches!(
                    policy.as_str(),
                    "HUMAN_REVIEW_REQUIRED" | "HumanReviewRequired"
                ) =>
            {
                format!("⚠️ `{state}`")
            }
            "PASSED" => format!("✅ `{state}`"),
            "CANCELLED" => format!("⚪ `{state}`"),
            "BLOCKED_BY_POLICY" => format!("🛑 `{state}`"),
            _ => format!("❌ `{state}`"),
        };
        out.push_str(&format!(
            "| `{commit}` | {state_badge} | `{policy}` | {summary} | `{duration}` | `{run_id}` |\n"
        ));
    }
    out.push_str("\n</details>\n");
    out.push_str(STICKY_HISTORY_END);
    out
}

pub(super) fn fits_pr_comment_limit(s: &str) -> bool {
    s.len() <= MAX_PR_COMMENT_CHARS && s.chars().count() <= MAX_PR_COMMENT_CHARS
}

fn update_fence_state(open_fence: &mut Option<usize>, line: &str) {
    match *open_fence {
        None => {
            let trimmed = line.trim_start();
            let ticks = trimmed.bytes().take_while(|&b| b == b'`').count();
            if ticks >= 3 {
                *open_fence = Some(ticks);
            }
        }
        Some(n) => {
            let trimmed = line.trim();
            if trimmed.len() >= n && trimmed.bytes().all(|b| b == b'`') {
                *open_fence = None;
            }
        }
    }
}

pub(super) fn count_unclosed_markdown(s: &str) -> (Option<usize>, usize) {
    let mut open_fence = None;
    let mut open_details = 0usize;
    for line in s.lines() {
        if open_fence.is_some() {
            update_fence_state(&mut open_fence, line);
            continue;
        }
        update_fence_state(&mut open_fence, line);
        let trimmed = line.trim();
        if trimmed == "<details>" || trimmed.starts_with("<details ") {
            open_details = open_details.saturating_add(1);
        } else if trimmed == "</details>" {
            open_details = open_details.saturating_sub(1);
        }
    }
    (open_fence, open_details)
}

pub(super) fn compact_passed_log_evidence(md: &str) -> Option<String> {
    let (prefix, tail) = md.split_once("\n#### Log Evidence")?;
    let (header_line, body) = tail.split_once('\n').unwrap_or((tail, ""));
    let mut kept_blocks = Vec::new();
    let mut omitted = 0usize;
    let mut in_block: Option<String> = None;
    let mut open_fence: Option<usize> = None;
    for line in body.lines() {
        if let Some(ref mut blk) = in_block {
            blk.push_str(line);
            blk.push('\n');
            let was_open = open_fence.is_some();
            update_fence_state(&mut open_fence, line);
            if !was_open && open_fence.is_none() && line.trim() == "</details>" {
                let finished = in_block.take().unwrap_or_default();
                let is_passed = finished
                    .lines()
                    .nth(1)
                    .is_some_and(|l| l.contains("</strong> — PASSED ("));
                if is_passed {
                    omitted = omitted.saturating_add(1);
                } else {
                    kept_blocks.push(finished);
                }
            }
        } else {
            let trimmed = line.trim();
            if trimmed == "<details>" || trimmed.starts_with("<details ") {
                in_block = Some(format!("{line}\n"));
                open_fence = None;
            }
        }
    }
    if let Some(unclosed) = in_block {
        kept_blocks.push(unclosed);
    }
    if omitted == 0 {
        return None;
    }
    let mut out = format!("{prefix}\n#### Log Evidence{header_line}\n");
    for blk in kept_blocks {
        out.push('\n');
        out.push_str(&blk);
    }
    out.push_str(&format!(
        "\n_Omitted logs for {omitted} passed step(s) to fit GitHub's character limit; inspect full step logs in CAS or Check Runs._\n"
    ));
    Some(out)
}

pub(super) fn omit_all_log_evidence(md: &str) -> Option<String> {
    let (prefix, _) = md.split_once("\n#### Log Evidence")?;
    Some(format!(
        "{prefix}\n#### Log Evidence (extracted from SHA-256 CAS)\n\n_Omitted to fit GitHub's character limit; inspect full step logs in CAS or Check Runs._\n"
    ))
}

pub(super) fn safe_truncate_markdown(md: &str, max_bytes: usize) -> String {
    if md.len() <= max_bytes {
        return md.to_string();
    }
    if max_bytes < 96 {
        return truncate(md, max_bytes);
    }
    const NOTICE: &str = "\n\n_…truncated to fit GitHub's character limit._\n";
    let mut keep = max_bytes.saturating_sub(NOTICE.len());
    for _ in 0..8 {
        let mut end = md.floor_char_boundary(keep);
        if let Some(slice) = md.get(..end)
            && let Some(nl) = slice.rfind('\n')
            && end.saturating_sub(nl) <= 256
        {
            end = nl;
        }
        let prefix = md.get(..end).unwrap_or("").trim_end();
        let (open_fence, open_details) = count_unclosed_markdown(prefix);
        let mut suffix = String::new();
        if let Some(n) = open_fence {
            suffix.push('\n');
            suffix.push_str(&"`".repeat(n));
        }
        for _ in 0..open_details {
            suffix.push_str("\n</details>");
        }
        suffix.push_str(NOTICE);
        if prefix.len() + suffix.len() <= max_bytes {
            return format!("{prefix}{suffix}");
        }
        let over = (prefix.len() + suffix.len()).saturating_sub(max_bytes);
        keep = end.saturating_sub(over.max(1));
    }
    truncate(md, max_bytes)
}

pub(super) fn compact_markdown_for_limit(md: &str, max_bytes: usize) -> String {
    if md.len() <= max_bytes {
        return md.to_string();
    }
    if let Some(c1) = compact_passed_log_evidence(md)
        && c1.len() <= max_bytes
    {
        return c1;
    }
    if let Some(c2) = omit_all_log_evidence(md) {
        return safe_truncate_markdown(&c2, max_bytes);
    }
    safe_truncate_markdown(md, max_bytes)
}

fn try_fit_with_history(head: &str, history: &[StickyRunEntry]) -> Option<String> {
    let head_clean = head.trim_end_matches('\n');
    for len in (1..=history.len()).rev() {
        if let Some(slice) = history.get(..len) {
            let candidate = format!("{head_clean}\n\n{}\n", render_sticky_history_block(slice));
            if fits_pr_comment_limit(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

pub(super) fn compose_sticky_pr_comment(
    existing_comment_body: Option<&str>,
    new_head_md: &str,
) -> String {
    let new_head_clean = strip_history_block(new_head_md).trim_end_matches('\n');
    let new_head_entry = parse_sticky_head_entry(new_head_clean);

    let mut raw_history = Vec::new();
    if let Some(old_body) = existing_comment_body {
        if let Some(prev_head) = parse_sticky_head_entry(old_body) {
            raw_history.push(prev_head);
        }
        raw_history.extend(parse_sticky_history(old_body));
    }

    let mut seen_keys: HashSet<(String, String)> = HashSet::new();
    if let Some(cur) = &new_head_entry {
        seen_keys.insert((cur.commit_sha.clone(), cur.run_id.clone()));
    }
    let mut history = Vec::new();
    for entry in raw_history {
        if seen_keys.insert((entry.commit_sha.clone(), entry.run_id.clone())) {
            history.push(entry);
            if history.len() >= MAX_STICKY_HISTORY_ENTRIES {
                break;
            }
        }
    }

    // Stage 0: keep full HEAD, trimming oldest history rows only when full HEAD already fits.
    if fits_pr_comment_limit(new_head_clean) {
        if !history.is_empty()
            && let Some(fitted) = try_fit_with_history(new_head_clean, &history)
        {
            return fitted;
        }
        if history.is_empty() {
            let with_nl = format!("{new_head_clean}\n");
            if fits_pr_comment_limit(&with_nl) {
                return with_nl;
            }
        }
    }

    // Stage 1: omit PASSED step logs in HEAD before evicting PR run history.
    if let Some(stage1) = compact_passed_log_evidence(new_head_clean) {
        if !history.is_empty()
            && let Some(fitted) = try_fit_with_history(&stage1, &history)
        {
            return fitted;
        }
        if history.is_empty() {
            let with_nl = format!("{stage1}\n");
            if fits_pr_comment_limit(&with_nl) {
                return with_nl;
            }
        }
    }

    // Stage 2: omit all Log Evidence in HEAD while preserving PR run history.
    if let Some(stage2) = omit_all_log_evidence(new_head_clean) {
        if !history.is_empty()
            && let Some(fitted) = try_fit_with_history(&stage2, &history)
        {
            return fitted;
        }
        let with_nl = format!("{stage2}\n");
        if fits_pr_comment_limit(&with_nl) {
            return with_nl;
        }
    }

    // Stage 3: fallback without history using section-aware compaction/balanced truncation.
    let with_trailing_newline = format!("{new_head_clean}\n");
    if fits_pr_comment_limit(&with_trailing_newline) {
        return with_trailing_newline;
    }
    compact_markdown_for_limit(new_head_clean, MAX_PR_COMMENT_CHARS)
}

fn escape_html_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' | '\n' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

fn is_safe_http_url(raw: &str) -> bool {
    (raw.starts_with("https://") || raw.starts_with("http://"))
        && !raw
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '(' | ')' | '<' | '>' | '"' | '\''))
}

pub(super) fn merge_queue_item_status_label(
    run_id: &str,
    active: &[sumex_core::QueuedPatch],
    merged: &[String],
    rejected: &[String],
) -> Option<&'static str> {
    if merged.iter().any(|id| id == run_id) {
        return Some("MERGED");
    }
    if rejected.iter().any(|id| id == run_id) {
        return Some("REJECTED");
    }
    active
        .iter()
        .find(|p| p.patch_id == run_id)
        .map(|p| match p.status {
            sumex_core::QueueItemStatus::Pending => "PENDING",
            sumex_core::QueueItemStatus::Speculating => "SPECULATING",
            sumex_core::QueueItemStatus::PassedWaitingHead => "PASSED_WAITING_HEAD",
            sumex_core::QueueItemStatus::Merged => "MERGED",
            sumex_core::QueueItemStatus::Rejected => "REJECTED",
        })
}

pub(super) fn render_merge_queue_status_markdown(
    run_id: &str,
    lane_repo: &str,
    lane_base: &str,
    active: &[sumex_core::QueuedPatch],
    merged: &[String],
    rejected: &[String],
) -> Option<String> {
    let status = merge_queue_item_status_label(run_id, active, merged, rejected)?;
    let lane_active: Vec<&sumex_core::QueuedPatch> = active
        .iter()
        .filter(|p| p.repo_id == lane_repo && p.base_commit == lane_base)
        .collect();
    let pos_suffix = lane_active
        .iter()
        .position(|p| p.patch_id == run_id)
        .map(|idx| format!(" | **Position:** `#{}`", idx + 1))
        .unwrap_or_default();
    Some(format!(
        "#### 🚦 Speculative Merge Queue\n\n- **Status:** `{}` | **Lane:** `{}@{}`{} | **Active lane depth:** `{}` | **Merged:** `{}` | **Rejected:** `{}`\n\n",
        sanitize_code_cell(status),
        sanitize_code_cell(lane_repo),
        sanitize_code_cell(utf8_prefix(lane_base, 12)),
        pos_suffix,
        lane_active.len(),
        merged.len(),
        rejected.len(),
    ))
}

impl GitHubPoller {
    #[cfg(test)]
    pub(super) async fn build_evidence_markdown(
        &self,
        res: &crate::engine::RunResult,
        pr_number: u64,
    ) -> String {
        self.build_evidence_markdown_with_review(res, pr_number, None)
            .await
    }

    #[cfg(test)]
    pub(super) async fn build_evidence_markdown_with_review(
        &self,
        res: &crate::engine::RunResult,
        pr_number: u64,
        semantic_diff: Option<&sumex_core::SemanticDiffSummary>,
    ) -> String {
        let empty = HashMap::new();
        self.build_evidence_markdown_with_review_logs_and_urls(
            res,
            pr_number,
            semantic_diff,
            &empty,
            &empty,
        )
        .await
    }

    pub(super) async fn build_evidence_markdown_with_review_logs_and_urls(
        &self,
        res: &crate::engine::RunResult,
        pr_number: u64,
        semantic_diff: Option<&sumex_core::SemanticDiffSummary>,
        cached_logs: &HashMap<String, String>,
        step_urls: &HashMap<String, String>,
    ) -> String {
        self.build_ref_evidence_markdown_inner(
            res,
            &format!("PR #{pr_number}"),
            semantic_diff,
            cached_logs,
            step_urls,
            false,
        )
        .await
    }

    pub(super) async fn build_on_demand_evidence_markdown_with_review_logs_and_urls(
        &self,
        res: &crate::engine::RunResult,
        pr_number: u64,
        semantic_diff: Option<&sumex_core::SemanticDiffSummary>,
        cached_logs: &HashMap<String, String>,
        step_urls: &HashMap<String, String>,
    ) -> String {
        self.build_ref_evidence_markdown_inner(
            res,
            &format!("PR #{pr_number}"),
            semantic_diff,
            cached_logs,
            step_urls,
            true,
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn build_ref_evidence_markdown(
        &self,
        res: &crate::engine::RunResult,
        ref_label: &str,
    ) -> String {
        let empty = HashMap::new();
        self.build_ref_evidence_markdown_with_review_logs_and_urls(
            res, ref_label, None, &empty, &empty,
        )
        .await
    }

    pub(super) async fn build_ref_evidence_markdown_with_review_logs_and_urls(
        &self,
        res: &crate::engine::RunResult,
        ref_label: &str,
        semantic_diff: Option<&sumex_core::SemanticDiffSummary>,
        cached_logs: &HashMap<String, String>,
        step_urls: &HashMap<String, String>,
    ) -> String {
        self.build_ref_evidence_markdown_inner(
            res,
            ref_label,
            semantic_diff,
            cached_logs,
            step_urls,
            false,
        )
        .await
    }

    async fn build_ref_evidence_markdown_inner(
        &self,
        res: &crate::engine::RunResult,
        ref_label: &str,
        semantic_diff: Option<&sumex_core::SemanticDiffSummary>,
        cached_logs: &HashMap<String, String>,
        step_urls: &HashMap<String, String>,
        is_on_demand: bool,
    ) -> String {
        let any_advisory_failed = res.steps.iter().any(super::checks::is_advisory_failed_step);
        let icon = if res.state == "PASSED"
            && (res.policy.decision == sumex_policy::PolicyDecision::HumanReviewRequired
                || any_advisory_failed)
        {
            "⚠️"
        } else if res.state == "PASSED" {
            "✅"
        } else if res.state == "CANCELLED" {
            "⚪"
        } else {
            "❌"
        };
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
        let mut head_entry = sticky_entry_for_run_result(res);
        head_entry.summary = self.engine.redact_str(&head_entry.summary);
        let head_prefix = format!("{marker}\n{}\n", encode_sticky_head_tag(&head_entry));
        let mut md = String::new();
        md.push_str(&format!(
            "### {icon} {heading} — {ref_label} (`{}`)\n\n",
            res.state
        ));
        md.push_str(&format!(
            "- **Run ID:** `{}` | **Latency (`patch_to_feedback`):** `{} ms`\n",
            res.run_id, res.patch_to_feedback_ms
        ));
        md.push_str(&format!(
            "- **Commit:** `{}` | **Virtual Tree:** `{}`\n",
            utf8_prefix(&res.base_commit, 12),
            utf8_prefix(&res.virtual_tree_hash, 24)
        ));
        let bundle_suffix = res
            .provenance_bundle_cas_hash
            .as_deref()
            .filter(|h| !h.is_empty())
            .map(|h| format!(" | **Cosign Bundle:** `{}`", sanitize_code_cell(h)))
            .unwrap_or_default();
        md.push_str(&format!(
            "- **Policy:** `{}` (Risk: `{}`, Blast Radius: `{:.2}`) | **SLSA Provenance v1:** `{}`{bundle_suffix}\n\n",
            res.policy.decision.as_str(),
            res.policy.risk_level.as_str(),
            res.policy.blast_radius_score,
            res.provenance_cas_hash
        ));

        if !res.policy.blast_radius_contributors.is_empty() {
            md.push_str("#### 📐 Blast Radius Contributors\n\n");
            for c in &res.policy.blast_radius_contributors {
                md.push_str(&format!(
                    "- `{}`\n",
                    sanitize_code_cell(&self.engine.redact_str(c))
                ));
            }
            md.push('\n');
        }

        if !res.policy.violations.is_empty() {
            md.push_str("#### 🛡️ Policy Violations\n\n");
            for v in &res.policy.violations {
                md.push_str(&format!(
                    "- `{}`\n",
                    sanitize_code_cell(&self.engine.redact_str(v))
                ));
            }
            md.push('\n');
        }

        let mq_section = {
            let (active, merged, rejected) = {
                let mq = self
                    .engine
                    .merge_queue
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                mq.snapshot()
            };
            render_merge_queue_status_markdown(
                &res.run_id,
                &res.repo_id,
                &res.base_commit,
                &active,
                &merged,
                &rejected,
            )
        };
        if let Some(section) = mq_section {
            md.push_str(&section);
        }

        let redact = |s: &str| self.engine.redact_str(s);
        if let Some(sd) = semantic_diff
            && let Some(section) =
                super::review_synthesis::render_semantic_ast_diff_markdown(sd, redact)
        {
            md.push_str(&section);
        }
        if let Some(section) =
            super::review_synthesis::render_eval_verdicts_markdown(&res.eval_verdicts, redact)
        {
            md.push_str(&section);
        }
        if let Some(section) =
            super::review_synthesis::render_appsec_sarif_markdown(&res.diagnostics, redact)
        {
            md.push_str(&section);
        }

        let mut step_logs: HashMap<String, String> = HashMap::new();
        for s in &res.steps {
            let log_text = if let Some(cached) = cached_logs.get(&s.raw_log_cas_hash) {
                cached.clone()
            } else {
                self.read_clean_cas_log(&s.raw_log_cas_hash).await
            };
            step_logs.insert(s.step_id.clone(), log_text);
        }

        let failed_steps: Vec<_> = res
            .steps
            .iter()
            .filter(|s| super::checks::is_blocking_failed_step(s))
            .collect();
        if !failed_steps.is_empty() {
            md.push_str("#### 🚨 Root Cause\n\n");
            for fs in &failed_steps {
                md.push_str(&format!(
                    "- **`{}`** (`{}`, exit `{}`, `{}` ms)\n",
                    sanitize_code_cell(&self.engine.redact_str(&fs.step_id)),
                    sanitize_code_cell(&fs.state),
                    fs.exit_code,
                    fs.duration_ms
                ));
                let mut showed_structured = false;
                for report in res.diagnostics.iter().filter(|r| r.step_id == fs.step_id) {
                    if append_diagnostics_markdown(&mut md, report, "  ") {
                        showed_structured = true;
                    }
                }
                let has_file_loc = res
                    .diagnostics
                    .iter()
                    .filter(|r| r.step_id == fs.step_id)
                    .flat_map(|r| r.diagnostics.iter())
                    .any(|d| d.file.is_some() && d.line.is_some());
                if (!showed_structured || !has_file_loc)
                    && let Some(raw_log) = step_logs.get(&fs.step_id)
                {
                    let tail = tail_non_empty_lines(raw_log, 25);
                    if !tail.is_empty() {
                        md.push_str(&format!("\n{}\n", fenced_code_block("text", &tail)));
                    }
                }
            }
            md.push('\n');
        }

        let advisory_steps: Vec<_> = res
            .steps
            .iter()
            .filter(|s| {
                super::checks::is_advisory_failed_step(s)
                    || (s.state == "PASSED"
                        && res.diagnostics.iter().any(|r| {
                            r.step_id == s.step_id
                                && r.diagnostics
                                    .iter()
                                    .any(|d| !matches!(d.category.as_str(), "security" | "sarif"))
                        }))
            })
            .collect();
        if !advisory_steps.is_empty() {
            md.push_str("#### ⚠️ Findings (Non-Blocking)\n\n");
            for ps in &advisory_steps {
                md.push_str(&format!(
                    "- **`{}`** (`{}`, exit `{}`, `{}` ms)\n",
                    sanitize_code_cell(&self.engine.redact_str(&ps.step_id)),
                    sanitize_code_cell(&ps.state),
                    ps.exit_code,
                    ps.duration_ms
                ));
                let is_adv_fail = super::checks::is_advisory_failed_step(ps);
                let mut showed_structured = false;
                for report in res.diagnostics.iter().filter(|r| r.step_id == ps.step_id) {
                    if is_adv_fail {
                        if append_diagnostics_markdown(&mut md, report, "  ") {
                            showed_structured = true;
                        }
                    } else {
                        let mut filtered = report.clone();
                        filtered
                            .diagnostics
                            .retain(|d| !matches!(d.category.as_str(), "security" | "sarif"));
                        if !filtered.diagnostics.is_empty()
                            && append_diagnostics_markdown(&mut md, &filtered, "  ")
                        {
                            showed_structured = true;
                        }
                    }
                }
                if is_adv_fail {
                    let has_file_loc = res
                        .diagnostics
                        .iter()
                        .filter(|r| r.step_id == ps.step_id)
                        .flat_map(|r| r.diagnostics.iter())
                        .any(|d| d.file.is_some() && d.line.is_some());
                    if (!showed_structured || !has_file_loc)
                        && let Some(raw_log) = step_logs.get(&ps.step_id)
                    {
                        let tail = tail_non_empty_lines(raw_log, 25);
                        if !tail.is_empty() {
                            md.push_str(&format!("\n{}\n", fenced_code_block("text", &tail)));
                        }
                    }
                }
            }
            md.push('\n');
        }

        if res.steps.is_empty() {
            md.push_str("_No pipeline steps executed (run ended before step dispatch)._\n");
        } else {
            md.push_str("| Step | State | Cache | Duration | Exit | Log CAS Hash |\n");
            md.push_str("| :--- | :---: | :--- | ---: | :---: | :--- |\n");
            for s in &res.steps {
                let sicon = if s.state == "PASSED" {
                    "✅"
                } else if s.state == "CANCELLED" {
                    "⚪"
                } else if super::checks::is_advisory_failed_step(s) {
                    "⚠️"
                } else {
                    "❌"
                };
                let safe_id = sanitize_code_cell(&self.engine.redact_str(&s.step_id));
                let step_cell = match step_urls.get(&s.step_id) {
                    Some(url) if is_safe_http_url(url) => format!("[`{safe_id}`]({url})"),
                    _ => format!("`{safe_id}`"),
                };
                let short_hash = sanitize_code_cell(utf8_prefix(&s.raw_log_cas_hash, 19));
                let state_cell = if s.state == "PASSED" && s.advisory {
                    format!("{} `{}` _(advisory)_", sicon, sanitize_code_cell(&s.state))
                } else {
                    format!("{} `{}`", sicon, sanitize_code_cell(&s.state))
                };
                md.push_str(&format!(
                    "| {step_cell} | {state_cell} | `{}` | `{} ms` | `{}` | `{}` |\n",
                    sanitize_code_cell(&s.cache_hit),
                    s.duration_ms,
                    s.exit_code,
                    short_hash
                ));
            }

            md.push_str("\n#### Log Evidence (extracted from SHA-256 CAS)\n");
            for s in &res.steps {
                let log_text = step_logs
                    .get(&s.step_id)
                    .map(|raw| {
                        if raw.len() > 3500 {
                            format!(
                                "... (truncated, showing last 3500 bytes) ...\n{}",
                                truncate_tail_utf8(raw, 3500)
                            )
                        } else {
                            raw.clone()
                        }
                    })
                    .unwrap_or_else(|| "(log not found in CAS)".to_string());
                let block = fenced_code_block("text", &log_text);
                md.push_str(&format!(
                    "\n<details>\n<summary><strong>{}</strong> — {} ({} ms, cache: {})</summary>\n\n{}\n\n</details>\n",
                    escape_html_text(&self.engine.redact_str(&s.step_id)),
                    escape_html_text(&s.state),
                    s.duration_ms,
                    escape_html_text(&s.cache_hit),
                    block
                ));
            }
        }
        if ref_label.starts_with("PR #") {
            md.push_str(
                "\n---\n_Comment `/recheck` on this PR to re-run Sumex CI (or `/test <step-id>` for on-demand steps) on the current commit._\n",
            );
        }
        format!("{head_prefix}{}", neutralize_sticky_markers(&md))
    }

    #[cfg(test)]
    pub(super) async fn upsert_pr_evidence_comment(
        &self,
        repo: &str,
        pr_number: u64,
        body_md: &str,
    ) -> Result<Option<String>> {
        self.upsert_pr_evidence_comment_with_marker(
            repo,
            pr_number,
            body_md,
            STICKY_EVIDENCE_MARKER,
        )
        .await
    }

    pub(super) async fn upsert_pr_evidence_comment_with_marker(
        &self,
        repo: &str,
        pr_number: u64,
        body_md: &str,
        marker: &str,
    ) -> Result<Option<String>> {
        if self.config.dry_run_status {
            return Ok(None);
        }
        validate_repo_slug(repo)?;
        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(None);
        }
        let list_url = format!(
            "{}/repos/{}/issues/{}/comments?per_page=100",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            pr_number
        );
        let token = self.resolve_auth_token(repo).await.ok().flatten();
        let identity = self.resolve_auth_identity(token.as_deref()).await;
        let is_app_auth = self.config.app_auth.is_some();
        let mut existing_comment: Option<(u64, String)> = None;
        match self
            .fetch_paginated_json_with_401_retry::<serde_json::Value>(
                repo,
                &list_url,
                token.as_deref(),
                None,
                true,
                false,
            )
            .await
        {
            Ok(PaginatedFetch::Items {
                items: comments, ..
            }) => {
                let advance_recheck = marker == STICKY_EVIDENCE_MARKER;
                let mut max_trusted_recheck_id = 0u64;
                for c in comments {
                    if advance_recheck
                        && let Ok(parsed) =
                            serde_json::from_value::<super::api::GhIssueComment>(c.clone())
                        && super::actor::is_trusted_recheck_commenter(&parsed)
                        && parsed
                            .body
                            .as_deref()
                            .is_some_and(super::actor::parse_recheck_comment_command)
                    {
                        max_trusted_recheck_id = max_trusted_recheck_id.max(parsed.id);
                    }
                    if existing_comment.is_none()
                        && is_sumex_authored_comment_with_marker(
                            &c,
                            identity.as_ref(),
                            is_app_auth,
                            marker,
                        )
                        && let Some(cid) = c.get("id").and_then(|i| i.as_u64())
                    {
                        let old_body = c
                            .get("body")
                            .and_then(|b| b.as_str())
                            .unwrap_or_default()
                            .to_string();
                        existing_comment = Some((cid, old_body));
                    }
                }
                if advance_recheck {
                    self.advance_handled_recheck_comment_id(
                        repo,
                        pr_number,
                        max_trusted_recheck_id,
                    )
                    .await;
                }
            }
            Ok(PaginatedFetch::NotFound | PaginatedFetch::NotModified) => {}
            Err(err) => {
                let redacted = self.sanitize_error(&format!("{err:#}"), token.as_deref());
                warn!(
                    repo = %repo,
                    pr = pr_number,
                    error = %redacted,
                    "failed listing PR comments; aborting upsert to avoid duplicate comment"
                );
                return Ok(None);
            }
        }

        let api_base = self.config.api_base_url.trim_end_matches('/');
        let post_url = format!("{api_base}/repos/{repo}/issues/{pr_number}/comments");

        if let Some((cid, old_body)) = existing_comment {
            let patch_body = compose_sticky_pr_comment(Some(&old_body), body_md);
            let patch_url = format!("{api_base}/repos/{repo}/issues/comments/{cid}");
            match self
                .send_sticky_comment_write(
                    repo,
                    reqwest::Method::PATCH,
                    &patch_url,
                    &serde_json::json!({ "body": patch_body }),
                    token.clone(),
                )
                .await
            {
                StickyCommentWriteOutcome::Ok(val) => {
                    return Ok(val
                        .get("html_url")
                        .and_then(|v| v.as_str())
                        .map(String::from));
                }
                StickyCommentWriteOutcome::RateLimited => {
                    warn!(repo = %repo, pr = pr_number, comment_id = cid, "PATCH PR evidence comment hit rate limit; skipping POST fallback");
                    return Ok(None);
                }
                StickyCommentWriteOutcome::HttpError { status, sanitized } => {
                    if status != StatusCode::FORBIDDEN && status != StatusCode::NOT_FOUND {
                        warn!(repo = %repo, pr = pr_number, comment_id = cid, %status, body = %sanitized, "failed to PATCH PR evidence comment");
                        return Ok(None);
                    }
                    warn!(repo = %repo, pr = pr_number, comment_id = cid, %status, "PATCH PR evidence comment denied/missing; falling back to POST");
                }
                StickyCommentWriteOutcome::Failed => return Ok(None),
            }
        }

        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(None);
        }

        let post_body = compose_sticky_pr_comment(None, body_md);
        match self
            .send_sticky_comment_write(
                repo,
                reqwest::Method::POST,
                &post_url,
                &serde_json::json!({ "body": post_body }),
                token,
            )
            .await
        {
            StickyCommentWriteOutcome::Ok(val) => Ok(val
                .get("html_url")
                .and_then(|v| v.as_str())
                .map(String::from)),
            StickyCommentWriteOutcome::HttpError { status, sanitized } => {
                warn!(repo = %repo, pr = pr_number, %status, body = %sanitized, "failed to upsert PR evidence comment");
                Ok(None)
            }
            StickyCommentWriteOutcome::RateLimited | StickyCommentWriteOutcome::Failed => Ok(None),
        }
    }

    pub(super) async fn send_sticky_comment_write(
        &self,
        repo: &str,
        method: reqwest::Method,
        url: &str,
        payload: &serde_json::Value,
        initial_token: Option<String>,
    ) -> StickyCommentWriteOutcome {
        const MAX_STICKY_COMMENT_WRITE_ATTEMPTS: u32 = 3;
        let Ok(client) = self.http_client() else {
            return StickyCommentWriteOutcome::Failed;
        };
        let mut active_token = initial_token;
        let mut attempt: u32 = 0;
        let mut refreshed_401 = false;
        for _ in 0..=MAX_STICKY_COMMENT_WRITE_ATTEMPTS {
            let mut req = client
                .request(method.clone(), url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .json(payload);
            if let Some(ref tok) = active_token {
                req = req.bearer_auth(tok);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    attempt = attempt.saturating_add(1);
                    let sanitized = self.sanitize_error(&e.to_string(), active_token.as_deref());
                    warn!(repo = %repo, %method, attempt, error = %sanitized, "PR evidence comment write transport error");
                    if attempt == MAX_STICKY_COMMENT_WRITE_ATTEMPTS {
                        return StickyCommentWriteOutcome::Failed;
                    }
                    let delay = super::checks::check_run_retry_delay_ms(
                        self.check_run_retry_base_ms,
                        attempt,
                    );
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
                return match crate::http_util::read_capped_json(
                    resp,
                    crate::http_util::MAX_API_RESPONSE_BYTES,
                )
                .await
                {
                    Ok(val) => StickyCommentWriteOutcome::Ok(val),
                    Err(e) => {
                        let sanitized =
                            self.sanitize_error(&e.to_string(), active_token.as_deref());
                        warn!(repo = %repo, %method, %status, error = %sanitized, "failed decoding PR evidence comment response");
                        StickyCommentWriteOutcome::Failed
                    }
                };
            }
            let raw_txt =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(status, &headers, Some(&raw_txt))
                .await;
            let sanitized = self.sanitize_error(&raw_txt, active_token.as_deref());
            if status == StatusCode::UNAUTHORIZED
                && self.config.app_auth.is_some()
                && !refreshed_401
            {
                refreshed_401 = true;
                self.invalidate_auth_token(repo).await;
                active_token = match self.resolve_auth_token(repo).await {
                    Ok(t) => t,
                    Err(e) => {
                        let err_txt = self.sanitize_error(&format!("{e:#}"), None);
                        warn!(repo = %repo, %method, error = %err_txt, "failed refreshing token after 401 on PR evidence comment write");
                        return StickyCommentWriteOutcome::Failed;
                    }
                };
                warn!(repo = %repo, %method, "PR evidence comment write got 401; refreshed token and retrying");
                continue;
            }
            if is_rate_limit_response(status, &headers, &raw_txt) {
                return StickyCommentWriteOutcome::RateLimited;
            }
            if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT {
                attempt = attempt.saturating_add(1);
                warn!(repo = %repo, %method, %status, attempt, body = %sanitized, "transient HTTP error writing PR evidence comment");
                if attempt == MAX_STICKY_COMMENT_WRITE_ATTEMPTS {
                    return StickyCommentWriteOutcome::HttpError { status, sanitized };
                }
                let delay =
                    super::checks::check_run_retry_delay_ms(self.check_run_retry_base_ms, attempt);
                tokio::time::sleep(crate::http_util::jittered_backoff(
                    std::time::Duration::from_millis(delay),
                    std::time::Duration::from_millis(2_500),
                ))
                .await;
                continue;
            }
            return StickyCommentWriteOutcome::HttpError { status, sanitized };
        }
        StickyCommentWriteOutcome::Failed
    }
}

pub(super) enum StickyCommentWriteOutcome {
    Ok(serde_json::Value),
    RateLimited,
    HttpError {
        status: StatusCode,
        sanitized: String,
    },
    Failed,
}
