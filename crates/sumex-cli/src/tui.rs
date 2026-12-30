// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::{Backend, CrosstermBackend};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::{Frame, Terminal};
use std::io::{self, IsTerminal};
use std::panic::PanicHookInfo;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;
use unicode_width::UnicodeWidthStr;

use crate::pb;

/// Returns true only when both stdout and stdin are attached to interactive terminals.
pub fn should_use_tui(stdout_is_tty: bool, stdin_is_tty: bool) -> bool {
    stdout_is_tty && stdin_is_tty
}

/// Checks whether the current process can safely enter raw mode / alternate screen.
pub fn can_launch_interactive_tui() -> bool {
    should_use_tui(io::stdout().is_terminal(), io::stdin().is_terminal())
}

/// Returns true for terminal `RunState` values that will not emit further transitions.
pub fn is_terminal_state(state: i32) -> bool {
    matches!(
        pb::RunState::try_from(state),
        Ok(pb::RunState::Passed
            | pb::RunState::Failed
            | pb::RunState::BlockedByPolicy
            | pb::RunState::Cancelled
            | pb::RunState::AdvisoryFailed)
    )
}

/// Color theme obeying the `NO_COLOR` specification and accessible contrast defaults.
#[derive(Debug, Clone, Copy, Default)]
pub struct TuiTheme {
    pub no_color: bool,
}

impl TuiTheme {
    pub fn from_env() -> Self {
        Self {
            no_color: std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
        }
    }

    fn badge_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn tone_style(&self, tone: StatusTone) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            let fg = match tone {
                StatusTone::Ok => Color::Green,
                StatusTone::Info => Color::Cyan,
                StatusTone::Warn => Color::Yellow,
                StatusTone::Danger => Color::Red,
            };
            Style::default().fg(fg).add_modifier(Modifier::BOLD)
        }
    }

    fn footer_style(&self) -> Style {
        // Default terminal foreground avoids low-contrast DarkGray across light/dark palettes.
        Style::default()
    }
}

/// Active scrollable pane in the interactive TUI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FocusPane {
    #[default]
    Diagnostics,
    Steps,
}

/// Mutable UI state tracked across redraws (scroll offset, color mode, and streaming badge).
#[derive(Debug, Clone, Default)]
pub struct TuiState {
    pub diag_scroll: u16,
    pub diag_max_scroll: u16,
    pub diag_page_step: u16,
    pub step_scroll: usize,
    pub step_max_scroll: usize,
    pub step_page_step: usize,
    pub focus: FocusPane,
    pub theme: TuiTheme,
    pub live_streaming: bool,
    pub status_note: Option<String>,
}

/// Incremental update delivered to the live TUI loop from background gRPC tasks.
#[derive(Debug)]
pub enum LiveUpdate {
    Event(pb::RunEvent),
    Snapshot(pb::SubmitPatchResponse),
    StreamClosed(Option<String>),
}

trait TerminalLifecycle: Send + Sync + 'static {
    fn enable_raw(&self) -> io::Result<()>;
    fn disable_raw(&self) -> io::Result<()>;
    fn enter_alt_screen(&self) -> io::Result<()>;
    fn leave_alt_screen(&self) -> io::Result<()>;
    fn show_cursor(&self) -> io::Result<()>;
}

struct CrosstermLifecycle;

impl TerminalLifecycle for CrosstermLifecycle {
    fn enable_raw(&self) -> io::Result<()> {
        enable_raw_mode()
    }

    fn disable_raw(&self) -> io::Result<()> {
        disable_raw_mode()
    }

    fn enter_alt_screen(&self) -> io::Result<()> {
        let mut stdout = io::stdout();
        crossterm::execute!(stdout, EnterAlternateScreen)
    }

    fn leave_alt_screen(&self) -> io::Result<()> {
        let mut stdout = io::stdout();
        crossterm::execute!(stdout, LeaveAlternateScreen)
    }

    fn show_cursor(&self) -> io::Result<()> {
        let mut stdout = io::stdout();
        crossterm::execute!(stdout, Show)
    }
}

type PanicHookFn = Arc<dyn Fn(&PanicHookInfo<'_>) + Send + Sync + 'static>;

struct TerminalGuard<L: TerminalLifecycle> {
    lifecycle: Arc<L>,
    raw_enabled: Arc<AtomicBool>,
    alt_entered: Arc<AtomicBool>,
    prev_hook: Option<PanicHookFn>,
}

fn cleanup_terminal_flags<L: TerminalLifecycle>(
    lifecycle: &L,
    raw_enabled: &AtomicBool,
    alt_entered: &AtomicBool,
) -> io::Result<()> {
    let mut first_err: Option<io::Error> = None;
    if alt_entered.swap(false, Ordering::SeqCst) {
        if let Err(e) = lifecycle.leave_alt_screen() {
            first_err = first_err.or(Some(e));
        }
        if let Err(e) = lifecycle.show_cursor() {
            first_err = first_err.or(Some(e));
        }
    }
    if raw_enabled.swap(false, Ordering::SeqCst)
        && let Err(e) = lifecycle.disable_raw()
    {
        first_err = first_err.or(Some(e));
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

impl<L: TerminalLifecycle> TerminalGuard<L> {
    fn enter(lifecycle: Arc<L>) -> io::Result<Self> {
        let raw_enabled = Arc::new(AtomicBool::new(false));
        let alt_entered = Arc::new(AtomicBool::new(false));
        let prev: PanicHookFn = Arc::from(std::panic::take_hook());
        let hook_prev = Arc::clone(&prev);
        let hook_lc = Arc::clone(&lifecycle);
        let hook_raw = Arc::clone(&raw_enabled);
        let hook_alt = Arc::clone(&alt_entered);
        std::panic::set_hook(Box::new(move |info| {
            let _ = cleanup_terminal_flags(&*hook_lc, &hook_raw, &hook_alt);
            hook_prev(info);
        }));

        let guard = Self {
            lifecycle,
            raw_enabled,
            alt_entered,
            prev_hook: Some(prev),
        };
        guard.lifecycle.enable_raw()?;
        guard.raw_enabled.store(true, Ordering::SeqCst);
        guard.lifecycle.enter_alt_screen()?;
        guard.alt_entered.store(true, Ordering::SeqCst);
        Ok(guard)
    }

    fn restore(&mut self) -> io::Result<()> {
        let res = cleanup_terminal_flags(&*self.lifecycle, &self.raw_enabled, &self.alt_entered);
        if !std::thread::panicking()
            && let Some(prev) = self.prev_hook.take()
        {
            let _ = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| prev(info)));
        }
        res
    }
}

impl<L: TerminalLifecycle> Drop for TerminalGuard<L> {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn is_exit_key(key: &KeyEvent) -> bool {
    if key.kind == KeyEventKind::Release {
        return false;
    }
    matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
        || (matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
            && key.modifiers.contains(KeyModifiers::CONTROL))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatusTone {
    Ok,
    Info,
    Warn,
    Danger,
}

fn format_step_state_label(state: i32, compact: bool) -> &'static str {
    match pb::RunState::try_from(state) {
        Ok(pb::RunState::Passed) => {
            if compact {
                "Pass"
            } else {
                "Passed"
            }
        }
        Ok(pb::RunState::Failed) => {
            if compact {
                "Fail"
            } else {
                "Failed"
            }
        }
        Ok(pb::RunState::Running) => {
            if compact {
                "Run"
            } else {
                "Running"
            }
        }
        Ok(pb::RunState::Queued) => {
            if compact {
                "Queue"
            } else {
                "Queued"
            }
        }
        Ok(pb::RunState::BlockedByPolicy) => {
            if compact {
                "Block"
            } else {
                "Blocked"
            }
        }
        Ok(pb::RunState::Cancelled) => {
            if compact {
                "Cncl"
            } else {
                "Cancelled"
            }
        }
        Ok(pb::RunState::AdvisoryFailed) => {
            if compact {
                "AdvWarn"
            } else {
                "Advisory"
            }
        }
        _ => "Unknown",
    }
}

fn format_cache_hit_label(cache_hit: i32, compact: bool) -> &'static str {
    match pb::CacheHitKind::try_from(cache_hit) {
        Ok(pb::CacheHitKind::CacheHitExactCas) => {
            if compact {
                "EXACT"
            } else {
                "EXACT_CAS"
            }
        }
        Ok(pb::CacheHitKind::CacheHitAstEarlyCutoff) => {
            if compact {
                "AST"
            } else {
                "AST_CUTOFF"
            }
        }
        _ => {
            if compact {
                "MISS"
            } else {
                "NONE"
            }
        }
    }
}

fn classify_step_state(state: i32) -> StatusTone {
    match pb::RunState::try_from(state) {
        Ok(pb::RunState::Passed) => StatusTone::Ok,
        Ok(pb::RunState::Running) => StatusTone::Info,
        Ok(pb::RunState::Failed | pb::RunState::BlockedByPolicy | pb::RunState::Cancelled) => {
            StatusTone::Danger
        }
        // Queued, AdvisoryFailed, and Unspecified map to StatusTone::Warn.
        _ => StatusTone::Warn,
    }
}

fn classify_cache_hit(cache_hit: i32) -> Option<StatusTone> {
    match pb::CacheHitKind::try_from(cache_hit) {
        Ok(pb::CacheHitKind::CacheHitExactCas | pb::CacheHitKind::CacheHitAstEarlyCutoff) => {
            Some(StatusTone::Ok)
        }
        _ => None,
    }
}

fn classify_policy_decision(pol: &pb::PolicySummary) -> StatusTone {
    let decision = pol.decision.trim().to_ascii_uppercase();
    match decision.as_str() {
        "BLOCK" => StatusTone::Danger,
        "HUMAN_REVIEW_REQUIRED" | "HUMANREVIEWREQUIRED" => StatusTone::Warn,
        "AUTO_MERGE" | "AUTOMERGE" | "ALLOW" | "PASS" => StatusTone::Ok,
        _ => StatusTone::Info,
    }
}

fn classify_run_status(resp: &pb::SubmitPatchResponse) -> (StatusTone, String) {
    let decision = resp
        .policy
        .as_ref()
        .map(|p| p.decision.trim().to_ascii_uppercase())
        .unwrap_or_default();
    let is_blocked = resp.state == pb::RunState::BlockedByPolicy as i32 || decision == "BLOCK";
    let is_review = decision == "HUMAN_REVIEW_REQUIRED" || decision == "HUMANREVIEWREQUIRED";

    if is_blocked {
        (StatusTone::Danger, "BLOCKED_BY_POLICY".into())
    } else if resp.state == pb::RunState::Failed as i32 {
        (StatusTone::Danger, "FAILED".into())
    } else if resp.state == pb::RunState::Cancelled as i32 {
        (StatusTone::Danger, "CANCELLED".into())
    } else if resp.state == pb::RunState::Queued as i32 {
        (StatusTone::Warn, "QUEUED".into())
    } else if resp.state == pb::RunState::Running as i32 {
        (StatusTone::Info, "RUNNING".into())
    } else if is_review {
        (StatusTone::Warn, "HUMAN_REVIEW_REQUIRED".into())
    } else if resp.state == pb::RunState::Passed as i32 {
        let advisory_warnings = resp
            .steps
            .iter()
            .filter(|s| s.state == pb::RunState::AdvisoryFailed as i32)
            .count();
        if advisory_warnings > 0 {
            (
                StatusTone::Warn,
                format!("Passed ({advisory_warnings} advisory)"),
            )
        } else {
            (StatusTone::Ok, "Passed".into())
        }
    } else {
        let st = pb::RunState::try_from(resp.state)
            .map(|s| format!("{s:?}"))
            .unwrap_or_else(|_| "UNKNOWN".into());
        (StatusTone::Warn, st)
    }
}

fn format_eval_verdicts_section(verdicts: &[pb::EvalVerdictSummary]) -> String {
    let passed = verdicts.iter().filter(|v| v.passed).count();
    let mut out = format!("Evals: {passed}/{} passed", verdicts.len());
    for v in verdicts.iter().filter(|v| !v.passed) {
        out.push_str(&format!(
            "\n  FAIL {} (model={} score={:.2}): {}",
            v.eval_id, v.model, v.score, v.reasoning
        ));
    }
    out
}

#[derive(Debug, serde::Deserialize)]
struct DiagAstContext {
    #[serde(default)]
    enclosing_symbol: Option<String>,
    #[serde(default)]
    snippet: String,
}

#[derive(Debug, serde::Deserialize)]
struct DiagCardItem {
    #[serde(default)]
    severity: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    line: Option<usize>,
    #[serde(default)]
    column: Option<usize>,
    #[serde(default)]
    ast_context: Option<DiagAstContext>,
    #[serde(default)]
    message: String,
    #[serde(default)]
    clean_stack_trace: Vec<String>,
    #[serde(default)]
    hint: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct DiagBundle {
    #[serde(default)]
    step_id: String,
    #[serde(default)]
    diagnostics: Vec<DiagCardItem>,
    #[serde(default)]
    truncated_count: usize,
}

const MAX_TUI_STACK_FRAMES: usize = 5;

fn diag_severity_tone(severity: &str) -> StatusTone {
    let lower = severity.trim().to_ascii_lowercase();
    if lower.contains("warn") {
        StatusTone::Warn
    } else if lower.contains("info") || lower.contains("note") {
        StatusTone::Info
    } else {
        StatusTone::Danger
    }
}

fn format_diag_location(item: &DiagCardItem) -> String {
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

fn try_format_diag_bundle(raw: &str, theme: TuiTheme) -> Option<Vec<Line<'static>>> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;
    if !obj
        .get("diagnostics")
        .is_some_and(serde_json::Value::is_array)
    {
        return None;
    }
    let bundle: DiagBundle = serde_json::from_value(val).ok()?;
    let mut lines = Vec::new();
    if !bundle.step_id.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("Step: {}", bundle.step_id),
            Style::default().add_modifier(Modifier::BOLD),
        )));
    }
    if bundle.diagnostics.is_empty() && bundle.truncated_count == 0 {
        lines.push(Line::from("  (no diagnostic items)"));
        return Some(lines);
    }
    for item in &bundle.diagnostics {
        let tone = diag_severity_tone(&item.severity);
        let loc = format_diag_location(item);
        let loc_empty = loc.is_empty();
        let header_style = theme.tone_style(tone);
        let mut header_spans = Vec::new();
        if !loc_empty {
            header_spans.push(Span::styled(loc, header_style));
            if !item.message.is_empty() {
                header_spans.push(Span::raw(" "));
            }
        }
        if !item.message.is_empty() {
            let msg_style = if loc_empty {
                header_style
            } else {
                Style::default()
            };
            header_spans.push(Span::styled(item.message.clone(), msg_style));
        }
        if header_spans.is_empty() {
            header_spans.push(Span::styled("(empty diagnostic)", header_style));
        }
        lines.push(Line::from(header_spans));

        if let Some(ctx) = &item.ast_context {
            if let Some(sym) = ctx.enclosing_symbol.as_deref().filter(|s| !s.is_empty()) {
                lines.push(Line::from(format!("  in {sym}")));
            }
            for snippet_line in ctx.snippet.lines() {
                lines.push(Line::from(vec![
                    Span::styled("  │ ", theme.tone_style(StatusTone::Info)),
                    Span::raw(snippet_line.to_string()),
                ]));
            }
        }
        for frame in item.clean_stack_trace.iter().take(MAX_TUI_STACK_FRAMES) {
            lines.push(Line::from(format!("  at {frame}")));
        }
        if item.clean_stack_trace.len() > MAX_TUI_STACK_FRAMES {
            let extra = item.clean_stack_trace.len() - MAX_TUI_STACK_FRAMES;
            lines.push(Line::from(format!("  ... (+{extra} frame(s))")));
        }
        if let Some(hint) = item.hint.as_deref().filter(|s| !s.is_empty()) {
            lines.push(Line::from(vec![
                Span::styled("  hint: ", theme.tone_style(StatusTone::Ok)),
                Span::raw(hint.to_string()),
            ]));
        }
    }
    if bundle.truncated_count > 0 {
        lines.push(Line::from(format!(
            "... (+{} additional diagnostic(s) truncated)",
            bundle.truncated_count
        )));
    }
    Some(lines)
}

fn format_diagnostics_lines(
    resp: &pb::SubmitPatchResponse,
    tone: StatusTone,
    theme: TuiTheme,
) -> Vec<Line<'static>> {
    if resp.distilled_diagnostics_json.is_empty() {
        return format_diagnostics_fallback(resp, tone)
            .split('\n')
            .map(|l| Line::from(l.to_string()))
            .collect();
    }
    let mut out = Vec::new();
    for (idx, entry) in resp.distilled_diagnostics_json.iter().enumerate() {
        if idx > 0 {
            out.push(Line::from("---"));
        }
        if let Some(card_lines) = try_format_diag_bundle(entry, theme) {
            out.extend(card_lines);
        } else {
            for raw_line in entry.split('\n') {
                out.push(Line::from(raw_line.to_string()));
            }
        }
    }
    if !resp.eval_verdicts.is_empty() {
        out.push(Line::from(""));
        for eval_line in format_eval_verdicts_section(&resp.eval_verdicts).split('\n') {
            out.push(Line::from(eval_line.to_string()));
        }
    }
    out
}

fn format_diagnostics_fallback(resp: &pb::SubmitPatchResponse, tone: StatusTone) -> String {
    let eval_section =
        (!resp.eval_verdicts.is_empty()).then(|| format_eval_verdicts_section(&resp.eval_verdicts));
    if !resp.distilled_diagnostics_json.is_empty() {
        let mut out = resp.distilled_diagnostics_json.join("\n---\n");
        if let Some(evals) = eval_section {
            out.push_str("\n\n");
            out.push_str(&evals);
        }
        return out;
    }
    if let Some(evals) = eval_section {
        if resp.eval_verdicts.iter().any(|v| !v.passed) {
            return evals;
        }
        let base = format_empty_diagnostics_notice(resp, tone);
        return format!("{base}\n\n{evals}");
    }
    format_empty_diagnostics_notice(resp, tone)
}

fn format_empty_diagnostics_notice(resp: &pb::SubmitPatchResponse, tone: StatusTone) -> String {
    match tone {
        StatusTone::Danger if resp.state == pb::RunState::BlockedByPolicy as i32 => {
            "Run BLOCKED_BY_POLICY — resolve policy violations above.".into()
        }
        StatusTone::Danger if resp.state == pb::RunState::Cancelled as i32 => {
            "Run CANCELLED before completion.".into()
        }
        StatusTone::Danger => {
            "Run FAILED — inspect step exit codes and server logs (no distilled diagnostics emitted).".into()
        }
        StatusTone::Info => "Run in progress — waiting for live step events…".into(),
        StatusTone::Warn => {
            let decision = resp
                .policy
                .as_ref()
                .map(|p| p.decision.as_str())
                .unwrap_or("");
            if decision.eq_ignore_ascii_case("HUMAN_REVIEW_REQUIRED")
                || decision.eq_ignore_ascii_case("HUMANREVIEWREQUIRED")
            {
                "HUMAN_REVIEW_REQUIRED — review policy findings above before merge.".into()
            } else if resp.state == pb::RunState::Passed as i32
                && resp
                    .steps
                    .iter()
                    .any(|s| s.state == pb::RunState::AdvisoryFailed as i32)
            {
                "Run passed with advisory step warning(s) — inspect step logs above.".into()
            } else {
                "Run has not passed yet (queued, running, or unspecified state).".into()
            }
        }
        StatusTone::Ok => {
            let any_step_failed = resp
                .steps
                .iter()
                .any(|s| s.state != pb::RunState::Passed as i32 && s.exit_code != 0);
            if any_step_failed {
                "One or more steps exited non-zero.".into()
            } else {
                "No errors — all steps passed!".into()
            }
        }
    }
}

fn count_wrapped_lines(text: &str, width: u16) -> u16 {
    let cols = usize::from(width.max(1));
    let mut total = 0usize;
    for line in text.split('\n') {
        let len = UnicodeWidthStr::width(line);
        let wrapped = if len == 0 { 1 } else { len.div_ceil(cols) };
        total = total.saturating_add(wrapped);
    }
    u16::try_from(total).unwrap_or(u16::MAX)
}

fn handle_scroll_key(state: &mut TuiState, key: &KeyEvent, page_step: u16) -> bool {
    if key.kind == KeyEventKind::Release {
        return false;
    }
    match key.code {
        KeyCode::Tab => {
            state.focus = match state.focus {
                FocusPane::Diagnostics => FocusPane::Steps,
                FocusPane::Steps => FocusPane::Diagnostics,
            };
            return true;
        }
        KeyCode::Char('[') => {
            state.step_scroll = state.step_scroll.saturating_sub(1);
            return true;
        }
        KeyCode::Char(']') => {
            state.step_scroll = state
                .step_scroll
                .saturating_add(1)
                .min(state.step_max_scroll);
            return true;
        }
        _ => {}
    }
    match state.focus {
        FocusPane::Diagnostics => {
            let page = if state.diag_page_step > 0 {
                state.diag_page_step
            } else {
                page_step.max(1)
            };
            let max_s = state.diag_max_scroll;
            let next = match key.code {
                KeyCode::Up | KeyCode::Char('k') => state.diag_scroll.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => {
                    state.diag_scroll.saturating_add(1).min(max_s)
                }
                KeyCode::PageUp => state.diag_scroll.saturating_sub(page),
                KeyCode::PageDown => state.diag_scroll.saturating_add(page).min(max_s),
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    state.diag_scroll.saturating_sub(page)
                }
                KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    state.diag_scroll.saturating_add(page).min(max_s)
                }
                KeyCode::Home | KeyCode::Char('g') => 0,
                KeyCode::End | KeyCode::Char('G') => max_s,
                _ => return false,
            };
            state.diag_scroll = next;
            true
        }
        FocusPane::Steps => {
            let page = if state.step_page_step > 0 {
                state.step_page_step
            } else {
                usize::from(page_step.max(1))
            };
            let max_s = state.step_max_scroll;
            let next = match key.code {
                KeyCode::Up | KeyCode::Char('k') => state.step_scroll.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => {
                    state.step_scroll.saturating_add(1).min(max_s)
                }
                KeyCode::PageUp => state.step_scroll.saturating_sub(page),
                KeyCode::PageDown => state.step_scroll.saturating_add(page).min(max_s),
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    state.step_scroll.saturating_sub(page)
                }
                KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    state.step_scroll.saturating_add(page).min(max_s)
                }
                KeyCode::Home | KeyCode::Char('g') => 0,
                KeyCode::End | KeyCode::Char('G') => max_s,
                _ => return false,
            };
            state.step_scroll = next;
            true
        }
    }
}

/// Applies one streamed `RunEvent` to the live response snapshot.
/// Returns `true` when `RunCompleted` is observed.
pub fn apply_run_event(resp: &mut pb::SubmitPatchResponse, event: pb::RunEvent) -> bool {
    let Some(payload) = event.payload else {
        return false;
    };
    match payload {
        pb::run_event::Payload::PolicyEvaluated(pe) => {
            if let Some(pol) = pe.policy {
                resp.policy = Some(pol);
            }
            false
        }
        pb::run_event::Payload::StepQueued(queued) => {
            if let Some(existing) = resp.steps.iter_mut().find(|s| s.step_id == queued.step_id) {
                if existing.state == pb::RunState::Unspecified as i32 {
                    existing.state = pb::RunState::Queued as i32;
                }
            } else {
                resp.steps.push(pb::StepSummary {
                    step_id: queued.step_id,
                    state: pb::RunState::Queued as i32,
                    cache_hit: pb::CacheHitKind::CacheHitNone as i32,
                    duration_ms: 0,
                    exit_code: 0,
                    flaky_detected: false,
                    raw_log_cas_hash: String::new(),
                    runner_backend: String::new(),
                    vm_boot_ms: 0,
                    worker_id: String::new(),
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    advisory: false,
                    queue_wait_ms: 0,
                });
            }
            false
        }
        pb::run_event::Payload::StepStarted(started) => {
            if let Some(existing) = resp.steps.iter_mut().find(|s| s.step_id == started.step_id) {
                existing.state = pb::RunState::Running as i32;
                if !started.runner_backend.is_empty() {
                    existing.runner_backend = started.runner_backend;
                }
                existing.vm_boot_ms = started.vm_boot_ms;
                if !started.worker_id.is_empty() {
                    existing.worker_id = started.worker_id;
                }
                existing.queue_wait_ms = started.queue_wait_ms;
            } else {
                resp.steps.push(pb::StepSummary {
                    step_id: started.step_id,
                    state: pb::RunState::Running as i32,
                    cache_hit: pb::CacheHitKind::CacheHitNone as i32,
                    duration_ms: 0,
                    exit_code: 0,
                    flaky_detected: false,
                    raw_log_cas_hash: String::new(),
                    runner_backend: started.runner_backend,
                    vm_boot_ms: started.vm_boot_ms,
                    worker_id: started.worker_id,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    advisory: false,
                    queue_wait_ms: started.queue_wait_ms,
                });
            }
            if resp.state == pb::RunState::Queued as i32
                || resp.state == pb::RunState::Unspecified as i32
            {
                resp.state = pb::RunState::Running as i32;
            }
            false
        }
        pb::run_event::Payload::StepFinished(finished) => {
            if let Some(summary) = finished.summary {
                if let Some(existing) = resp.steps.iter_mut().find(|s| s.step_id == summary.step_id)
                {
                    *existing = summary;
                } else {
                    resp.steps.push(summary);
                }
            }
            false
        }
        pb::run_event::Payload::DiagnosticsReady(diag) => {
            if !diag.distilled_json.is_empty()
                && !resp
                    .distilled_diagnostics_json
                    .iter()
                    .any(|existing| existing == &diag.distilled_json)
            {
                resp.distilled_diagnostics_json.push(diag.distilled_json);
            }
            false
        }
        pb::run_event::Payload::RunCompleted(done) => {
            resp.state = done.final_state;
            resp.patch_to_feedback_ms = done.patch_to_feedback_ms;
            if !done.steps.is_empty() {
                resp.steps = done.steps;
            }
            if done.policy.is_some() {
                resp.policy = done.policy;
            }
            if !done.provenance_cas_hash.is_empty() {
                resp.provenance_cas_hash = done.provenance_cas_hash;
            }
            if !done.provenance_bundle_cas_hash.is_empty() {
                resp.provenance_bundle_cas_hash = done.provenance_bundle_cas_hash;
            }
            if !done.eval_verdicts.is_empty() {
                resp.eval_verdicts = done.eval_verdicts;
            }
            true
        }
        pb::run_event::Payload::LogChunk(_) => false,
    }
}

pub fn draw_run_ui_with_state(f: &mut Frame, resp: &pb::SubmitPatchResponse, state: &mut TuiState) {
    let area = f.area();
    let compact = area.width < 80;
    let short = area.height < 24;
    let inner_width = area.width.saturating_sub(2).max(1);

    let (status_tone, header_status) = classify_run_status(resp);
    let policy_lines = if let Some(pol) = &resp.policy {
        let violations = if pol.violations.is_empty() {
            "none".to_string()
        } else {
            pol.violations.join("; ")
        };
        let decision_label = crate::output::normalize_policy_decision(&pol.decision).to_string();
        let decision_style = state.theme.tone_style(classify_policy_decision(pol));
        let line1 = if compact {
            Line::from(vec![
                Span::raw("Dec: "),
                Span::styled(decision_label, decision_style),
                Span::raw(format!(
                    " | Risk: {} | BR: {:.2}",
                    pol.risk_level, pol.blast_radius_score
                )),
            ])
        } else {
            Line::from(vec![
                Span::raw("Decision: "),
                Span::styled(decision_label, decision_style),
                Span::raw(format!(
                    "  |  Risk: {}  |  Blast Radius: {:.2}",
                    pol.risk_level, pol.blast_radius_score
                )),
            ])
        };
        let mut lines = vec![line1, Line::from(format!("Violations: {violations}"))];
        if !pol.blast_radius_contributors.is_empty() {
            lines.push(Line::from(format!(
                "Contributors: {}",
                pol.blast_radius_contributors.join(", ")
            )));
        }
        if !resp.provenance_bundle_cas_hash.is_empty() {
            let label = if compact { "Bundle" } else { "Cosign Bundle" };
            lines.push(Line::from(format!(
                "{label}: {}",
                resp.provenance_bundle_cas_hash
            )));
        }
        lines
    } else if !resp.provenance_bundle_cas_hash.is_empty() {
        let label = if compact { "Bundle" } else { "Cosign Bundle" };
        vec![
            Line::from("Policy: (none)"),
            Line::from(format!("{label}: {}", resp.provenance_bundle_cas_hash)),
        ]
    } else {
        vec![Line::from("Policy: (none)")]
    };

    let policy_text_lines = policy_lines
        .iter()
        .map(|l| {
            let s: String = l.spans.iter().map(|sp| sp.content.as_ref()).collect();
            count_wrapped_lines(&s, inner_width)
        })
        .fold(0u16, u16::saturating_add);
    let max_policy_h = if short { 5 } else { 7 };
    let policy_height = policy_text_lines.saturating_add(2).clamp(3, max_policy_h);
    let header_height = if compact { 4 } else { 3 };
    let min_table_h = if short { 4 } else { 6 };
    let min_diag_h = if short { 4 } else { 5 };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_height),
            Constraint::Length(policy_height),
            Constraint::Min(min_table_h),
            Constraint::Min(min_diag_h),
            Constraint::Length(1),
        ])
        .split(area);

    let [header_area, policy_area, table_area, diag_area, footer_area] = *chunks else {
        return;
    };

    let badge = if state.live_streaming {
        " SUMEX [LIVE] "
    } else {
        " SUMEX "
    };
    let status_style = state.theme.tone_style(status_tone);
    let header_lines = if compact {
        let run_line = match &state.status_note {
            Some(note) => format!("Run: {} | {note}", resp.run_id),
            None => format!("Run: {}", resp.run_id),
        };
        vec![
            Line::from(vec![
                Span::styled(badge, state.theme.badge_style()),
                Span::raw(" "),
                Span::styled(header_status, status_style),
                Span::raw(format!(" ({} ms)", resp.patch_to_feedback_ms)),
            ]),
            Line::from(run_line),
        ]
    } else {
        let mut spans = vec![
            Span::styled(badge, state.theme.badge_style()),
            Span::raw(format!(" Run: {}  |  Status: ", resp.run_id)),
            Span::styled(header_status, status_style),
            Span::raw(format!(
                "  |  patch_to_feedback: {} ms",
                resp.patch_to_feedback_ms
            )),
        ];
        if let Some(note) = &state.status_note {
            spans.push(Span::raw(format!("  |  {note}")));
        }
        vec![Line::from(spans)]
    };

    let header = Paragraph::new(header_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Speculative Run"),
    );
    f.render_widget(header, header_area);

    let policy_widget = Paragraph::new(policy_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Policy Verdict"),
        );
    f.render_widget(policy_widget, policy_area);

    let rows = resp.steps.iter().map(|s| {
        let st = format_step_state_label(s.state, compact);
        let ch = format_cache_hit_label(s.cache_hit, compact);
        let dur = if compact {
            format!("{}ms", s.duration_ms)
        } else {
            format!("{} ms", s.duration_ms)
        };
        let state_style = state.theme.tone_style(classify_step_state(s.state));
        let cache_style = classify_cache_hit(s.cache_hit)
            .map(|tone| state.theme.tone_style(tone))
            .unwrap_or_default();
        let exit_style = if s.exit_code != 0 {
            if s.state == pb::RunState::AdvisoryFailed as i32 {
                state.theme.tone_style(StatusTone::Warn)
            } else {
                state.theme.tone_style(StatusTone::Danger)
            }
        } else {
            Style::default()
        };
        Row::new(vec![
            Cell::from(s.step_id.clone()),
            Cell::from(Span::styled(st, state_style)),
            Cell::from(Span::styled(ch, cache_style)),
            Cell::from(dur),
            Cell::from(Span::styled(s.exit_code.to_string(), exit_style)),
        ])
    });
    let (headers, widths) = if compact {
        (
            ["Step", "State", "Cache", "Time", "Ex"],
            [
                Constraint::Min(12),
                Constraint::Length(8),
                Constraint::Length(8),
                Constraint::Length(7),
                Constraint::Length(4),
            ],
        )
    } else {
        (
            ["Step", "State", "Cache", "Duration", "Exit"],
            [
                Constraint::Percentage(25),
                Constraint::Percentage(20),
                Constraint::Percentage(25),
                Constraint::Percentage(15),
                Constraint::Percentage(15),
            ],
        )
    };
    let table_visible_rows = usize::from(table_area.height.saturating_sub(3)).max(1);
    state.step_page_step = table_visible_rows;
    state.step_max_scroll = resp.steps.len().saturating_sub(table_visible_rows);
    state.step_scroll = state.step_scroll.min(state.step_max_scroll);
    let steps_focus_mark = if state.focus == FocusPane::Steps {
        " *"
    } else {
        ""
    };
    let steps_title = if state.step_max_scroll > 0 {
        format!(
            "DAG Steps{steps_focus_mark} [{}/{} ↑/↓]",
            state.step_scroll.saturating_add(1),
            state.step_max_scroll.saturating_add(1)
        )
    } else {
        format!("DAG Steps{steps_focus_mark}")
    };
    let table = Table::new(rows, widths)
        .header(Row::new(headers).style(Style::default().add_modifier(Modifier::BOLD)))
        .block(Block::default().borders(Borders::ALL).title(steps_title));
    let mut table_state = TableState::default().with_offset(state.step_scroll);
    f.render_stateful_widget(table, table_area, &mut table_state);

    let diag_lines_vec = format_diagnostics_lines(resp, status_tone, state.theme);
    let diag_inner_w = diag_area.width.saturating_sub(2).max(1);
    let diag_inner_h = diag_area.height.saturating_sub(2).max(1);
    state.diag_page_step = diag_inner_h;
    let diag_lines = diag_lines_vec
        .iter()
        .map(|l| {
            let s: String = l.spans.iter().map(|sp| sp.content.as_ref()).collect();
            count_wrapped_lines(&s, diag_inner_w)
        })
        .fold(0u16, u16::saturating_add);
    state.diag_max_scroll = diag_lines.saturating_sub(diag_inner_h);
    state.diag_scroll = state.diag_scroll.min(state.diag_max_scroll);

    let diag_focus_mark = if state.focus == FocusPane::Diagnostics {
        " *"
    } else {
        ""
    };
    let diag_title = if state.diag_max_scroll > 0 {
        format!(
            "Distilled Diagnostics{diag_focus_mark} [{}/{} ↑/↓]",
            state.diag_scroll.saturating_add(1),
            state.diag_max_scroll.saturating_add(1)
        )
    } else {
        format!("Distilled Diagnostics{diag_focus_mark}")
    };
    let diag = Paragraph::new(diag_lines_vec)
        .wrap(Wrap { trim: false })
        .scroll((state.diag_scroll, 0))
        .block(Block::default().borders(Borders::ALL).title(diag_title));
    f.render_widget(diag, diag_area);

    let footer_text = if compact {
        "Tab pane | [/] steps | j/k scroll | q exit"
    } else {
        "Tab switch pane | [/] scroll steps | ↑/↓/j/k/PgUp/PgDn scroll | q, Esc, or Ctrl+C to exit"
    };
    let footer = Paragraph::new(footer_text).style(state.theme.footer_style());
    f.render_widget(footer, footer_area);
}

#[cfg(test)]
pub fn draw_run_ui(f: &mut Frame, resp: &pb::SubmitPatchResponse) {
    let mut state = TuiState::default();
    draw_run_ui_with_state(f, resp, &mut state);
}

#[cfg(test)]
fn run_tui_loop_with_state<B: Backend, P>(
    terminal: &mut Terminal<B>,
    resp: &pb::SubmitPatchResponse,
    state: &mut TuiState,
    mut poll_event: P,
) -> Result<()>
where
    <B as Backend>::Error: Send + Sync + 'static,
    P: FnMut() -> io::Result<Option<Event>>,
{
    loop {
        terminal.draw(|f| draw_run_ui_with_state(f, resp, state))?;
        if let Some(Event::Key(k)) = poll_event()? {
            if is_exit_key(&k) {
                break;
            }
            let _ = handle_scroll_key(state, &k, 5);
        }
    }
    Ok(())
}

#[cfg(test)]
fn run_tui_loop<B: Backend, P>(
    terminal: &mut Terminal<B>,
    resp: &pb::SubmitPatchResponse,
    poll_event: P,
) -> Result<()>
where
    <B as Backend>::Error: Send + Sync + 'static,
    P: FnMut() -> io::Result<Option<Event>>,
{
    let mut state = TuiState::default();
    run_tui_loop_with_state(terminal, resp, &mut state, poll_event)
}

fn run_live_tui_loop<B: Backend, P>(
    terminal: &mut Terminal<B>,
    resp: &mut pb::SubmitPatchResponse,
    state: &mut TuiState,
    rx: &mut mpsc::Receiver<LiveUpdate>,
    mut poll_event: P,
) -> Result<()>
where
    <B as Backend>::Error: Send + Sync + 'static,
    P: FnMut() -> io::Result<Option<Event>>,
{
    loop {
        while let Ok(update) = rx.try_recv() {
            match update {
                LiveUpdate::Event(ev) => {
                    if apply_run_event(resp, ev) {
                        state.live_streaming = false;
                    }
                }
                LiveUpdate::Snapshot(snap) => {
                    let done = is_terminal_state(snap.state);
                    *resp = snap;
                    if done {
                        state.live_streaming = false;
                    }
                }
                LiveUpdate::StreamClosed(note) => {
                    state.live_streaming = false;
                    state.status_note = note;
                }
            }
        }
        terminal.draw(|f| draw_run_ui_with_state(f, resp, state))?;
        if let Some(Event::Key(k)) = poll_event()? {
            if is_exit_key(&k) {
                break;
            }
            let _ = handle_scroll_key(state, &k, 5);
        }
    }
    Ok(())
}

/// Renders an interactive live TUI that consumes `StreamRunEvents` updates until exit.
pub fn render_live_run_tui(
    mut initial: pb::SubmitPatchResponse,
    mut rx: mpsc::Receiver<LiveUpdate>,
) -> Result<pb::SubmitPatchResponse> {
    let mut guard = TerminalGuard::enter(Arc::new(CrosstermLifecycle))?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let mut state = TuiState {
        theme: TuiTheme::from_env(),
        live_streaming: !is_terminal_state(initial.state),
        ..TuiState::default()
    };

    run_live_tui_loop(&mut terminal, &mut initial, &mut state, &mut rx, || {
        if event::poll(Duration::from_millis(50))? {
            Ok(Some(event::read()?))
        } else {
            Ok(None)
        }
    })?;

    guard.restore()?;
    Ok(initial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn draws_passed_and_failed_tui_screens() {
        let passed = pb::SubmitPatchResponse {
            run_id: "run_pass".into(),
            virtual_tree_hash: "sha256:1".into(),
            state: pb::RunState::Passed as i32,
            policy: None,
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 12,
            steps: vec![pb::StepSummary {
                step_id: "check".into(),
                state: pb::RunState::Passed as i32,
                cache_hit: pb::CacheHitKind::CacheHitExactCas as i32,
                duration_ms: 0,
                exit_code: 0,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:abc".into(),
                runner_backend: String::new(),
                vm_boot_ms: 0,
                worker_id: String::new(),
                l1_cache_hits: 0,
                blobs_fetched: 0,
                advisory: false,
                queue_wait_ms: 0,
            }],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
        term.draw(|f| draw_run_ui(f, &passed)).unwrap();

        let mut failed = passed;
        failed.state = pb::RunState::Failed as i32;
        failed.distilled_diagnostics_json = vec![r#"{"error":"E0308"}"#.into()];
        term.draw(|f| draw_run_ui(f, &failed)).unwrap();
    }

    fn buffer_text(term: &Terminal<TestBackend>) -> String {
        let buf = term.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_policy_and_accurate_non_passing_summaries() {
        let blocked = pb::SubmitPatchResponse {
            run_id: "run_blk".into(),
            virtual_tree_hash: "sha256:2".into(),
            state: pb::RunState::BlockedByPolicy as i32,
            policy: Some(pb::PolicySummary {
                risk_level: "HIGH".into(),
                decision: "BLOCK".into(),
                violations: vec!["SECRET_LEAK_GITHUB_TOKEN".into()],
                blast_radius_score: 0.95,
                blast_radius_contributors: vec![],
            }),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 8,
            steps: vec![],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
        term.draw(|f| draw_run_ui(f, &blocked)).unwrap();
        let blk_txt = buffer_text(&term);
        assert!(
            blk_txt.contains("BLOCK"),
            "missing policy decision:\n{blk_txt}"
        );
        assert!(
            blk_txt.contains("HIGH"),
            "missing policy risk_level:\n{blk_txt}"
        );
        assert!(
            blk_txt.contains("SECRET_LEAK_GITHUB_TOKEN"),
            "missing policy violation:\n{blk_txt}"
        );
        assert!(
            !blk_txt.contains("No errors — all steps passed!"),
            "blocked run wrongly reported all steps passed:\n{blk_txt}"
        );

        let review = pb::SubmitPatchResponse {
            run_id: "run_rev".into(),
            virtual_tree_hash: "sha256:3".into(),
            state: pb::RunState::Passed as i32,
            policy: Some(pb::PolicySummary {
                risk_level: "MEDIUM".into(),
                decision: "HUMAN_REVIEW_REQUIRED".into(),
                violations: vec!["TEST_INTEGRITY_DELTA".into()],
                blast_radius_score: 0.55,
                blast_radius_contributors: vec![],
            }),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 14,
            steps: vec![],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        term.draw(|f| draw_run_ui(f, &review)).unwrap();
        let rev_txt = buffer_text(&term);
        assert!(rev_txt.contains("HUMAN_REVIEW_REQUIRED"), "\n{rev_txt}");
        assert!(rev_txt.contains("MEDIUM"), "\n{rev_txt}");
        assert!(rev_txt.contains("TEST_INTEGRITY_DELTA"), "\n{rev_txt}");
        assert!(
            !rev_txt.contains("No errors — all steps passed!"),
            "\n{rev_txt}"
        );

        let failed_no_diag = pb::SubmitPatchResponse {
            run_id: "run_fail".into(),
            virtual_tree_hash: "sha256:4".into(),
            state: pb::RunState::Failed as i32,
            policy: None,
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 20,
            steps: vec![],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        term.draw(|f| draw_run_ui(f, &failed_no_diag)).unwrap();
        let fail_txt = buffer_text(&term);
        assert!(
            !fail_txt.contains("No errors — all steps passed!"),
            "failed run wrongly reported all steps passed:\n{fail_txt}"
        );
    }

    #[test]
    fn exit_keys_handle_ctrl_c_q_esc_and_loop_exits_on_ctrl_c() {
        assert!(is_exit_key(&KeyEvent::new(
            KeyCode::Char('q'),
            KeyModifiers::NONE
        )));
        assert!(is_exit_key(&KeyEvent::new(
            KeyCode::Esc,
            KeyModifiers::NONE
        )));
        assert!(is_exit_key(&KeyEvent::new(
            KeyCode::Char('c'),
            KeyModifiers::CONTROL
        )));
        assert!(!is_exit_key(&KeyEvent::new(
            KeyCode::Char('c'),
            KeyModifiers::NONE
        )));
        assert!(!is_exit_key(&KeyEvent::new_with_kind(
            KeyCode::Char('c'),
            KeyModifiers::CONTROL,
            KeyEventKind::Release
        )));

        let resp = pb::SubmitPatchResponse {
            run_id: "r_ctrlc".into(),
            virtual_tree_hash: "sha256:0".into(),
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
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut events = vec![
            Some(Event::Key(KeyEvent::new(
                KeyCode::Char('c'),
                KeyModifiers::NONE,
            ))),
            Some(Event::Key(KeyEvent::new(
                KeyCode::Char('c'),
                KeyModifiers::CONTROL,
            ))),
        ]
        .into_iter();
        let mut polls = 0usize;
        run_tui_loop(&mut term, &resp, || {
            polls += 1;
            Ok(events.next().flatten())
        })
        .unwrap();
        assert_eq!(polls, 2);
    }

    #[derive(Default)]
    struct MockLifecycle {
        enable_raw_calls: std::sync::atomic::AtomicUsize,
        disable_raw_calls: std::sync::atomic::AtomicUsize,
        enter_alt_calls: std::sync::atomic::AtomicUsize,
        leave_alt_calls: std::sync::atomic::AtomicUsize,
        show_cursor_calls: std::sync::atomic::AtomicUsize,
        fail_enter_alt: std::sync::atomic::AtomicBool,
    }

    impl TerminalLifecycle for MockLifecycle {
        fn enable_raw(&self) -> io::Result<()> {
            self.enable_raw_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn disable_raw(&self) -> io::Result<()> {
            self.disable_raw_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn enter_alt_screen(&self) -> io::Result<()> {
            self.enter_alt_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self
                .fail_enter_alt
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(io::Error::other("alt screen failed"));
            }
            Ok(())
        }
        fn leave_alt_screen(&self) -> io::Result<()> {
            self.leave_alt_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn show_cursor(&self) -> io::Result<()> {
            self.show_cursor_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn terminal_guard_restores_on_error_partial_init_and_panic_with_hook_restoration() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        static PANIC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _lock = PANIC_LOCK.lock().unwrap();

        // 1. Normal drop cleanup
        let lc1 = Arc::new(MockLifecycle::default());
        {
            let _g = TerminalGuard::enter(Arc::clone(&lc1)).unwrap();
        }
        assert_eq!(lc1.enable_raw_calls.load(Ordering::SeqCst), 1);
        assert_eq!(lc1.disable_raw_calls.load(Ordering::SeqCst), 1);
        assert_eq!(lc1.leave_alt_calls.load(Ordering::SeqCst), 1);
        assert_eq!(lc1.show_cursor_calls.load(Ordering::SeqCst), 1);

        // 2. Partial init error (enter_alt fails after enable_raw succeeded) -> disable_raw still runs
        let lc2 = Arc::new(MockLifecycle::default());
        lc2.fail_enter_alt.store(true, Ordering::SeqCst);
        assert!(TerminalGuard::enter(Arc::clone(&lc2)).is_err());
        assert_eq!(lc2.enable_raw_calls.load(Ordering::SeqCst), 1);
        assert_eq!(lc2.disable_raw_calls.load(Ordering::SeqCst), 1);
        assert_eq!(lc2.leave_alt_calls.load(Ordering::SeqCst), 0);

        // 3. Panic hook restoration on normal drop, plus safe unwind on panic without SIGABRT
        let prev_orig = std::panic::take_hook();
        let sentinel_count = Arc::new(AtomicUsize::new(0));
        let sentinel_flag = Arc::clone(&sentinel_count);
        std::panic::set_hook(Box::new(move |_| {
            sentinel_flag.fetch_add(1, Ordering::SeqCst);
        }));

        let lc_normal = Arc::new(MockLifecycle::default());
        {
            let _g = TerminalGuard::enter(Arc::clone(&lc_normal)).unwrap();
        }
        // After normal drop, panic hook was restored to sentinel (subsequent panic doesn't call lc_normal)
        let res_after_normal = std::panic::catch_unwind(|| {
            panic!("after normal drop");
        });
        assert!(res_after_normal.is_err());
        assert_eq!(sentinel_count.load(Ordering::SeqCst), 1);
        assert_eq!(lc_normal.disable_raw_calls.load(Ordering::SeqCst), 1);

        let lc3 = Arc::new(MockLifecycle::default());
        let lc3_panicked = Arc::new(AtomicBool::new(false));
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = TerminalGuard::enter(Arc::clone(&lc3)).unwrap();
            lc3_panicked.store(true, Ordering::SeqCst);
            panic!("boom inside tui");
        }));
        assert!(res.is_err());
        assert!(lc3_panicked.load(Ordering::SeqCst));
        // Panic hook cleaned up once, Drop during unwind neither double-cleaned nor aborted
        assert_eq!(lc3.disable_raw_calls.load(Ordering::SeqCst), 1);
        assert_eq!(lc3.leave_alt_calls.load(Ordering::SeqCst), 1);
        assert_eq!(lc3.show_cursor_calls.load(Ordering::SeqCst), 1);
        assert_eq!(sentinel_count.load(Ordering::SeqCst), 2);

        // Restore original test runner hook
        let _ = std::panic::take_hook();
        std::panic::set_hook(prev_orig);
    }

    #[test]
    fn issue_207_tty_policy_color_no_color_compact_scroll_and_live_stream() {
        // 1. TTY detection matrix
        assert!(should_use_tui(true, true));
        assert!(!should_use_tui(false, true));
        assert!(!should_use_tui(true, false));
        assert!(!should_use_tui(false, false));

        // 2. AUTO_MERGE stays Green even when a build/test step fails; footer never uses DarkGray
        let auto_merge_failed = pb::SubmitPatchResponse {
            run_id: "run_am_fail".into(),
            virtual_tree_hash: "sha256:am".into(),
            state: pb::RunState::Failed as i32,
            policy: Some(pb::PolicySummary {
                risk_level: "LOW".into(),
                decision: "AUTO_MERGE".into(),
                violations: vec![],
                blast_radius_score: 0.12,
                blast_radius_contributors: vec![],
            }),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 55,
            steps: vec![pb::StepSummary {
                step_id: "unit-tests".into(),
                state: pb::RunState::Failed as i32,
                cache_hit: pb::CacheHitKind::CacheHitNone as i32,
                duration_ms: 42,
                exit_code: 101,
                flaky_detected: false,
                raw_log_cas_hash: String::new(),
                runner_backend: "overlay".into(),
                vm_boot_ms: 0,
                worker_id: String::new(),
                l1_cache_hits: 0,
                blobs_fetched: 0,
                advisory: false,
                queue_wait_ms: 0,
            }],
            distilled_diagnostics_json: (1..=18)
                .map(|i| format!("diag-line-{i}: compiler error sample"))
                .collect(),
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };

        let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let mut color_state = TuiState {
            theme: TuiTheme { no_color: false },
            ..TuiState::default()
        };
        term.draw(|f| draw_run_ui_with_state(f, &auto_merge_failed, &mut color_state))
            .unwrap();
        let buf = term.backend().buffer();
        let mut found_auto_merge_green = false;
        let mut found_dark_gray_footer = false;
        for y in 0..buf.area.height {
            let row_str: String = (0..buf.area.width)
                .map(|x| buf[(x, y)].symbol().chars().next().unwrap_or(' '))
                .collect();
            if let Some(col) = row_str.find("AUTO_MERGE")
                && buf[(col as u16, y)].fg == Color::Green
            {
                found_auto_merge_green = true;
            }
            if y == buf.area.height - 1 {
                for x in 0..buf.area.width {
                    if buf[(x, y)].fg == Color::DarkGray {
                        found_dark_gray_footer = true;
                    }
                }
            }
        }
        assert!(
            found_auto_merge_green,
            "AUTO_MERGE policy decision must remain Green on step failure"
        );
        assert!(
            !found_dark_gray_footer,
            "footer must not use low-contrast Color::DarkGray"
        );

        // 3. NO_COLOR emits zero non-Reset colors
        let mut no_color_state = TuiState {
            theme: TuiTheme { no_color: true },
            ..TuiState::default()
        };
        term.draw(|f| draw_run_ui_with_state(f, &auto_merge_failed, &mut no_color_state))
            .unwrap();
        let nc_buf = term.backend().buffer();
        for y in 0..nc_buf.area.height {
            for x in 0..nc_buf.area.width {
                assert_eq!(
                    nc_buf[(x, y)].fg,
                    Color::Reset,
                    "NO_COLOR fg leak at ({x},{y})"
                );
                assert_eq!(
                    nc_buf[(x, y)].bg,
                    Color::Reset,
                    "NO_COLOR bg leak at ({x},{y})"
                );
            }
        }

        // 4. 60x20 compact layout + diagnostics scrolling (Down/j/PgDn/End/Up/k/Home)
        let mut small_term = Terminal::new(TestBackend::new(60, 20)).unwrap();
        let mut small_state = TuiState {
            theme: TuiTheme { no_color: false },
            ..TuiState::default()
        };
        small_term
            .draw(|f| draw_run_ui_with_state(f, &auto_merge_failed, &mut small_state))
            .unwrap();
        let top_txt = buffer_text(&small_term);
        assert!(top_txt.contains("run_am_fail"), "\n{top_txt}");
        assert!(top_txt.contains("AUTO_MERGE"), "\n{top_txt}");
        assert!(top_txt.contains("unit-tests"), "\n{top_txt}");
        assert!(top_txt.contains("diag-line-1"), "\n{top_txt}");
        assert!(small_state.diag_max_scroll > 0);

        assert!(handle_scroll_key(
            &mut small_state,
            &KeyEvent::new(KeyCode::End, KeyModifiers::NONE),
            5
        ));
        assert_eq!(small_state.diag_scroll, small_state.diag_max_scroll);
        small_term
            .draw(|f| draw_run_ui_with_state(f, &auto_merge_failed, &mut small_state))
            .unwrap();
        let bot_txt = buffer_text(&small_term);
        assert!(bot_txt.contains("diag-line-18"), "\n{bot_txt}");

        assert!(handle_scroll_key(
            &mut small_state,
            &KeyEvent::new(KeyCode::Up, KeyModifiers::NONE),
            5
        ));
        assert_eq!(small_state.diag_scroll, small_state.diag_max_scroll - 1);
        assert!(handle_scroll_key(
            &mut small_state,
            &KeyEvent::new(KeyCode::Home, KeyModifiers::NONE),
            5
        ));
        assert_eq!(small_state.diag_scroll, 0);

        // 5. Live StreamRunEvents reducer and loop transition
        let mut live_resp = pb::SubmitPatchResponse {
            run_id: "run_live".into(),
            virtual_tree_hash: String::new(),
            state: pb::RunState::Queued as i32,
            policy: None,
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 0,
            steps: vec![],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        let (tx, mut rx) = mpsc::channel(16);
        tx.try_send(LiveUpdate::Event(pb::RunEvent {
            run_id: "run_live".into(),
            timestamp_unix_ms: 1,
            payload: Some(pb::run_event::Payload::PolicyEvaluated(
                pb::PolicyEvaluatedEvent {
                    policy: Some(pb::PolicySummary {
                        risk_level: "LOW".into(),
                        decision: "AUTO_MERGE".into(),
                        violations: vec![],
                        blast_radius_score: 0.05,
                        blast_radius_contributors: vec![],
                    }),
                },
            )),
        }))
        .unwrap();
        tx.try_send(LiveUpdate::Event(pb::RunEvent {
            run_id: "run_live".into(),
            timestamp_unix_ms: 2,
            payload: Some(pb::run_event::Payload::StepStarted(pb::StepStartedEvent {
                step_id: "check".into(),
                runner_backend: "overlay".into(),
                vm_boot_ms: 3,
                worker_id: String::new(),
                queue_wait_ms: 0,
            })),
        }))
        .unwrap();
        tx.try_send(LiveUpdate::Event(pb::RunEvent {
            run_id: "run_live".into(),
            timestamp_unix_ms: 3,
            payload: Some(pb::run_event::Payload::StepFinished(
                pb::StepFinishedEvent {
                    summary: Some(pb::StepSummary {
                        step_id: "check".into(),
                        state: pb::RunState::Passed as i32,
                        cache_hit: pb::CacheHitKind::CacheHitExactCas as i32,
                        duration_ms: 0,
                        exit_code: 0,
                        flaky_detected: false,
                        raw_log_cas_hash: String::new(),
                        runner_backend: "overlay".into(),
                        vm_boot_ms: 0,
                        worker_id: String::new(),
                        l1_cache_hits: 0,
                        blobs_fetched: 0,
                        advisory: false,
                        queue_wait_ms: 0,
                    }),
                },
            )),
        }))
        .unwrap();
        tx.try_send(LiveUpdate::Event(pb::RunEvent {
            run_id: "run_live".into(),
            timestamp_unix_ms: 4,
            payload: Some(pb::run_event::Payload::DiagnosticsReady(
                pb::DiagnosticsReadyEvent {
                    step_id: "check".into(),
                    distilled_json: "{\"ok\":true}".into(),
                    compression_ratio: 0.9,
                },
            )),
        }))
        .unwrap();
        tx.try_send(LiveUpdate::Event(pb::RunEvent {
            run_id: "run_live".into(),
            timestamp_unix_ms: 5,
            payload: Some(pb::run_event::Payload::RunCompleted(
                pb::RunCompletedEvent {
                    final_state: pb::RunState::Passed as i32,
                    patch_to_feedback_ms: 19,
                    steps: vec![],
                    policy: None,
                    provenance_cas_hash: String::new(),
                    provenance_bundle_cas_hash: String::new(),
                    eval_verdicts: vec![],
                },
            )),
        }))
        .unwrap();

        let mut live_state = TuiState {
            live_streaming: true,
            ..TuiState::default()
        };
        let mut key_seq = vec![Some(Event::Key(KeyEvent::new(
            KeyCode::Char('q'),
            KeyModifiers::NONE,
        )))]
        .into_iter();
        run_live_tui_loop(&mut term, &mut live_resp, &mut live_state, &mut rx, || {
            Ok(key_seq.next().flatten())
        })
        .unwrap();
        assert_eq!(live_resp.state, pb::RunState::Passed as i32);
        assert_eq!(live_resp.patch_to_feedback_ms, 19);
        assert_eq!(live_resp.steps.len(), 1);
        assert_eq!(live_resp.distilled_diagnostics_json, vec!["{\"ok\":true}"]);
        assert!(!live_state.live_streaming);
    }

    #[test]
    fn issue_226_apply_run_event_tracks_step_queued_without_regressing_active_steps() {
        let mut resp = pb::SubmitPatchResponse {
            run_id: "run_q".into(),
            state: pb::RunState::Queued as i32,
            steps: vec![
                pb::StepSummary {
                    step_id: "other".into(),
                    state: pb::RunState::Running as i32,
                    ..Default::default()
                },
                pb::StepSummary {
                    step_id: "unspec".into(),
                    state: pb::RunState::Unspecified as i32,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        // Upgrade existing Unspecified step to Queued without touching Running "other".
        apply_run_event(
            &mut resp,
            pb::RunEvent {
                run_id: "run_q".into(),
                timestamp_unix_ms: 0,
                payload: Some(pb::run_event::Payload::StepQueued(pb::StepQueuedEvent {
                    step_id: "unspec".into(),
                    concurrency_group: "mutation".into(),
                    queue_position: 1,
                    reason: "slot limit".into(),
                })),
            },
        );
        assert_eq!(resp.steps[0].state, pb::RunState::Running as i32);
        assert_eq!(resp.steps[1].state, pb::RunState::Queued as i32);

        let done = apply_run_event(
            &mut resp,
            pb::RunEvent {
                run_id: "run_q".into(),
                timestamp_unix_ms: 1,
                payload: Some(pb::run_event::Payload::StepQueued(pb::StepQueuedEvent {
                    step_id: "mut".into(),
                    concurrency_group: "mutation".into(),
                    queue_position: 2,
                    reason: "slot limit".into(),
                })),
            },
        );
        assert!(!done);
        assert_eq!(resp.steps.len(), 3);
        assert_eq!(resp.steps[2].step_id, "mut");
        assert_eq!(resp.steps[2].state, pb::RunState::Queued as i32);

        let started_done = apply_run_event(
            &mut resp,
            pb::RunEvent {
                run_id: "run_q".into(),
                timestamp_unix_ms: 2,
                payload: Some(pb::run_event::Payload::StepStarted(pb::StepStartedEvent {
                    step_id: "mut".into(),
                    runner_backend: "warm".into(),
                    vm_boot_ms: 0,
                    worker_id: "warm-1".into(),
                    queue_wait_ms: 123,
                })),
            },
        );
        assert!(!started_done);
        assert_eq!(resp.steps[2].state, pb::RunState::Running as i32);
        assert_eq!(resp.steps[2].worker_id, "warm-1");
        assert_eq!(resp.steps[2].queue_wait_ms, 123);

        // Subsequent StepStarted with empty worker_id must preserve existing worker_id.
        let started_empty_done = apply_run_event(
            &mut resp,
            pb::RunEvent {
                run_id: "run_q".into(),
                timestamp_unix_ms: 2,
                payload: Some(pb::run_event::Payload::StepStarted(pb::StepStartedEvent {
                    step_id: "mut".into(),
                    runner_backend: "warm".into(),
                    vm_boot_ms: 0,
                    worker_id: String::new(),
                    queue_wait_ms: 125,
                })),
            },
        );
        assert!(!started_empty_done);
        assert_eq!(resp.steps[2].worker_id, "warm-1");
        assert_eq!(resp.steps[2].queue_wait_ms, 125);

        // Late StepQueued must not regress Running back to Queued.
        apply_run_event(
            &mut resp,
            pb::RunEvent {
                run_id: "run_q".into(),
                timestamp_unix_ms: 3,
                payload: Some(pb::run_event::Payload::StepQueued(pb::StepQueuedEvent {
                    step_id: "mut".into(),
                    concurrency_group: "mutation".into(),
                    queue_position: 1,
                    reason: "late".into(),
                })),
            },
        );
        assert_eq!(resp.steps[2].state, pb::RunState::Running as i32);
        assert_eq!(resp.steps[0].state, pb::RunState::Running as i32);
    }

    #[test]
    fn wave_d1_unicode_wrap_step_scroll_focus_toggle_contributors_and_run_completed_fields() {
        // 1. Wide Unicode characters wrap by display width (6 chars * 2 cols = 12 cols => 3 lines at width 4).
        assert_eq!(count_wrapped_lines("日本語テスト", 4), 3);

        // 2. Tab switches pane; [/] scrolls steps clamped; Steps/Diagnostics navigation & page_step override.
        let mut st = TuiState {
            diag_max_scroll: 10,
            diag_page_step: 4,
            step_max_scroll: 5,
            step_page_step: 3,
            ..TuiState::default()
        };
        assert_eq!(st.focus, FocusPane::Diagnostics);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.diag_scroll, 1);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.diag_scroll, 2);
        assert!(!handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE),
            2
        ));
        assert!(!handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.diag_scroll, 2);
        st.diag_scroll = 0;
        st.diag_page_step = 0;
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.diag_scroll, 2);
        st.diag_scroll = 0;
        st.diag_page_step = 4;
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.diag_scroll, 4);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL),
            2
        ));
        assert_eq!(st.diag_scroll, 8);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
            2
        ));
        assert_eq!(st.diag_scroll, 4);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.diag_scroll, 0);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char(']'), KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 1);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('['), KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 0);

        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.focus, FocusPane::Steps);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 1);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 2);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Up, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 1);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 0);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 3);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 0);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL),
            2
        ));
        assert_eq!(st.step_scroll, 3);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
            2
        ));
        assert_eq!(st.step_scroll, 0);
        assert!(!handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE),
            2
        ));
        assert!(!handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 0);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::End, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 5);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Home, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 0);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('G'), KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 5);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 0);
        assert!(!handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
            2
        ));
        st.step_page_step = 0;
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.step_scroll, 2);
        assert!(handle_scroll_key(
            &mut st,
            &KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            2
        ));
        assert_eq!(st.focus, FocusPane::Diagnostics);

        // 3. Rendering Contributors, normalized HUMAN_REVIEW_REQUIRED, focus mark, and step scroll offset.
        let steps: Vec<pb::StepSummary> = (0..12)
            .map(|i| pb::StepSummary {
                step_id: format!("step-{i:02}"),
                state: pb::RunState::Passed as i32,
                cache_hit: pb::CacheHitKind::CacheHitNone as i32,
                ..Default::default()
            })
            .collect();
        let mut resp = pb::SubmitPatchResponse {
            run_id: "run-d1".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: pb::RunState::Passed as i32,
            policy: Some(pb::PolicySummary {
                risk_level: "MEDIUM".into(),
                decision: "HUMANREVIEWREQUIRED".into(),
                violations: vec![],
                blast_radius_score: 0.55,
                blast_radius_contributors: vec!["deploy/x.yaml".into()],
            }),
            steps,
            ..Default::default()
        };
        let mut term = Terminal::new(TestBackend::new(100, 26)).unwrap();
        let mut ui_state = TuiState {
            focus: FocusPane::Steps,
            ..TuiState::default()
        };
        term.draw(|f| draw_run_ui_with_state(f, &resp, &mut ui_state))
            .unwrap();
        let txt_top = buffer_text(&term);
        assert!(txt_top.contains("HUMAN_REVIEW_REQUIRED"), "{txt_top}");
        assert!(txt_top.contains("Contributors: deploy/x.yaml"), "{txt_top}");
        assert!(txt_top.contains("DAG Steps * ["), "{txt_top}");
        assert!(!txt_top.contains("Distilled Diagnostics *"), "{txt_top}");
        assert!(ui_state.step_max_scroll > 0);
        assert!(ui_state.step_page_step > 0);
        assert!(ui_state.diag_page_step > 0);

        let mut single_step_resp = resp.clone();
        single_step_resp.steps.truncate(1);
        let mut diag_focus_state = TuiState {
            focus: FocusPane::Diagnostics,
            ..TuiState::default()
        };
        term.draw(|f| draw_run_ui_with_state(f, &single_step_resp, &mut diag_focus_state))
            .unwrap();
        let txt_single = buffer_text(&term);
        assert!(
            txt_single.contains("Distilled Diagnostics *"),
            "{txt_single}"
        );
        assert!(!txt_single.contains("DAG Steps *"), "{txt_single}");
        assert!(!txt_single.contains("DAG Steps ["), "{txt_single}");

        ui_state.step_scroll = ui_state.step_max_scroll;
        term.draw(|f| draw_run_ui_with_state(f, &resp, &mut ui_state))
            .unwrap();
        let txt_bot = buffer_text(&term);
        assert!(txt_bot.contains("step-11"), "{txt_bot}");
        assert!(!txt_bot.contains("step-00"), "{txt_bot}");

        // 4. apply_run_event merges non-empty provenance & eval_verdicts and never wipes with empty.
        apply_run_event(
            &mut resp,
            pb::RunEvent {
                run_id: "run-d1".into(),
                timestamp_unix_ms: 1,
                payload: Some(pb::run_event::Payload::RunCompleted(
                    pb::RunCompletedEvent {
                        final_state: pb::RunState::Passed as i32,
                        patch_to_feedback_ms: 5,
                        steps: vec![],
                        policy: None,
                        provenance_cas_hash: "sha256:p1".into(),
                        provenance_bundle_cas_hash: "sha256:b1".into(),
                        eval_verdicts: vec![pb::EvalVerdictSummary {
                            eval_id: "e1".into(),
                            model: "m1".into(),
                            passed: true,
                            score: 1.0,
                            reasoning: "ok".into(),
                        }],
                    },
                )),
            },
        );
        assert_eq!(resp.provenance_cas_hash, "sha256:p1");
        assert_eq!(resp.provenance_bundle_cas_hash, "sha256:b1");
        assert_eq!(resp.eval_verdicts.len(), 1);
        apply_run_event(
            &mut resp,
            pb::RunEvent {
                run_id: "run-d1".into(),
                timestamp_unix_ms: 2,
                payload: Some(pb::run_event::Payload::RunCompleted(
                    pb::RunCompletedEvent {
                        final_state: pb::RunState::Passed as i32,
                        patch_to_feedback_ms: 6,
                        steps: vec![],
                        policy: None,
                        provenance_cas_hash: String::new(),
                        provenance_bundle_cas_hash: String::new(),
                        eval_verdicts: vec![],
                    },
                )),
            },
        );
        assert_eq!(resp.provenance_cas_hash, "sha256:p1");
        assert_eq!(resp.provenance_bundle_cas_hash, "sha256:b1");
        assert_eq!(resp.eval_verdicts.len(), 1);
    }

    #[test]
    fn issue_308_tui_renders_compact_status_note_bundle_and_eval_verdicts() {
        let mut resp = pb::SubmitPatchResponse {
            run_id: "r308".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: pb::RunState::Failed as i32,
            policy: Some(pb::PolicySummary {
                risk_level: "MEDIUM".into(),
                decision: "HUMAN_REVIEW_REQUIRED".into(),
                violations: vec![],
                blast_radius_score: 0.55,
                blast_radius_contributors: vec!["deploy/x.yaml".into()],
            }),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 12,
            steps: vec![],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: "sha256:bundle308".into(),
            eval_verdicts: vec![
                pb::EvalVerdictSummary {
                    eval_id: "ok-eval".into(),
                    model: "m1".into(),
                    passed: true,
                    score: 0.95,
                    reasoning: "all good".into(),
                },
                pb::EvalVerdictSummary {
                    eval_id: "bad-eval".into(),
                    model: "m2".into(),
                    passed: false,
                    score: 0.2,
                    reasoning: "missed auth check".into(),
                },
            ],
        };
        let mut state = TuiState {
            status_note: Some("polling retry".into()),
            ..TuiState::default()
        };

        // Compact (<80 cols) shows status_note, Bundle hash, and failed eval details without fallback noise.
        let mut compact_term = Terminal::new(TestBackend::new(70, 24)).unwrap();
        compact_term
            .draw(|f| draw_run_ui_with_state(f, &resp, &mut state))
            .unwrap();
        let compact_txt = buffer_text(&compact_term);
        assert!(compact_txt.contains("polling retry"), "{compact_txt}");
        assert!(
            compact_txt.contains("Bundle: sha256:bundle308"),
            "{compact_txt}"
        );
        assert!(compact_txt.contains("Evals: 1/2 passed"), "{compact_txt}");
        assert!(
            compact_txt.contains("FAIL bad-eval (model=m2 score=0.20): missed auth check"),
            "{compact_txt}"
        );
        assert!(!compact_txt.contains("FAIL ok-eval"), "{compact_txt}");
        assert!(
            !compact_txt.contains("no distilled diagnostics emitted"),
            "{compact_txt}"
        );

        // Wide layout labels Cosign Bundle explicitly.
        let mut wide_term = Terminal::new(TestBackend::new(110, 28)).unwrap();
        wide_term
            .draw(|f| draw_run_ui_with_state(f, &resp, &mut state))
            .unwrap();
        let wide_txt = buffer_text(&wide_term);
        assert!(
            wide_txt.contains("Cosign Bundle: sha256:bundle308"),
            "{wide_txt}"
        );

        // Diagnostics + evals renders both sections.
        resp.distilled_diagnostics_json = vec!["diag line".into()];
        let both = format_diagnostics_fallback(&resp, StatusTone::Danger);
        assert!(both.contains("diag line"), "{both}");
        assert!(both.contains("Evals: 1/2 passed"), "{both}");
        assert!(both.contains("FAIL bad-eval"), "{both}");

        // Passed-only evals with no diagnostics keeps fallback notice plus eval summary.
        resp.distilled_diagnostics_json.clear();
        resp.state = pb::RunState::Passed as i32;
        resp.eval_verdicts.retain(|v| v.passed);
        let ok_only = format_diagnostics_fallback(&resp, StatusTone::Ok);
        assert!(
            ok_only.contains("No errors — all steps passed!"),
            "{ok_only}"
        );
        assert!(ok_only.contains("Evals: 1/1 passed"), "{ok_only}");

        // Absent policy still displays bundle hash when present and omits it when empty.
        resp.policy = None;
        let mut no_pol_bundle = Terminal::new(TestBackend::new(110, 28)).unwrap();
        no_pol_bundle
            .draw(|f| draw_run_ui_with_state(f, &resp, &mut state))
            .unwrap();
        let no_pol_bundle_txt = buffer_text(&no_pol_bundle);
        assert!(
            no_pol_bundle_txt.contains("Policy: (none)"),
            "{no_pol_bundle_txt}"
        );
        assert!(
            no_pol_bundle_txt.contains("Cosign Bundle: sha256:bundle308"),
            "{no_pol_bundle_txt}"
        );
        resp.provenance_bundle_cas_hash.clear();
        let mut no_pol_empty = Terminal::new(TestBackend::new(110, 28)).unwrap();
        no_pol_empty
            .draw(|f| draw_run_ui_with_state(f, &resp, &mut state))
            .unwrap();
        let no_pol_empty_txt = buffer_text(&no_pol_empty);
        assert!(
            no_pol_empty_txt.contains("Policy: (none)"),
            "{no_pol_empty_txt}"
        );
        assert!(!no_pol_empty_txt.contains("Bundle:"), "{no_pol_empty_txt}");
    }

    #[test]
    fn issue_305_step_classifications_and_structured_diagnostic_cards() {
        assert_eq!(
            classify_step_state(pb::RunState::Passed as i32),
            StatusTone::Ok
        );
        assert_eq!(
            classify_step_state(pb::RunState::Running as i32),
            StatusTone::Info
        );
        assert_eq!(
            classify_step_state(pb::RunState::Failed as i32),
            StatusTone::Danger
        );
        assert_eq!(
            classify_step_state(pb::RunState::BlockedByPolicy as i32),
            StatusTone::Danger
        );
        assert_eq!(
            classify_step_state(pb::RunState::Cancelled as i32),
            StatusTone::Danger
        );
        assert_eq!(
            classify_step_state(pb::RunState::Queued as i32),
            StatusTone::Warn
        );
        assert_eq!(classify_step_state(99), StatusTone::Warn);

        assert_eq!(
            classify_cache_hit(pb::CacheHitKind::CacheHitExactCas as i32),
            Some(StatusTone::Ok)
        );
        assert_eq!(
            classify_cache_hit(pb::CacheHitKind::CacheHitAstEarlyCutoff as i32),
            Some(StatusTone::Ok)
        );
        assert_eq!(
            classify_cache_hit(pb::CacheHitKind::CacheHitNone as i32),
            None
        );

        assert_eq!(diag_severity_tone("warning"), StatusTone::Warn);
        assert_eq!(diag_severity_tone("info"), StatusTone::Info);
        assert_eq!(diag_severity_tone("note"), StatusTone::Info);
        assert_eq!(diag_severity_tone("error"), StatusTone::Danger);

        let bundle = serde_json::json!({
            "step_id": "cargo-test",
            "diagnostics": [
                {
                    "severity": "error",
                    "code": "E0308",
                    "file": "src/lib.rs",
                    "line": 42,
                    "column": 9,
                    "message": "mismatched types",
                    "ast_context": {
                        "enclosing_symbol": "fn compute()",
                        "snippet": "let x: u32 = \"nope\";\nreturn x;"
                    },
                    "clean_stack_trace": ["f1", "f2", "f3", "f4", "f5", "f6", "f7"],
                    "hint": "parse string to u32"
                },
                {
                    "severity": "warning",
                    "message": "bare warning"
                },
                {
                    "severity": "error"
                }
            ],
            "truncated_count": 3
        })
        .to_string();
        let empty_bundle = r#"{"step_id":"lint","diagnostics":[],"truncated_count":0}"#.to_string();
        let trunc_only_bundle =
            r#"{"step_id":"trunc-only","diagnostics":[],"truncated_count":2}"#.to_string();
        let five_frame_bundle = serde_json::json!({
            "step_id": "exact-five",
            "diagnostics": [
                {
                    "severity": "error",
                    "message": "exact five frames",
                    "clean_stack_trace": ["a1", "a2", "a3", "a4", "a5"]
                }
            ],
            "truncated_count": 0
        })
        .to_string();
        let no_diag_key = r#"{"ok":true}"#.to_string();
        let plain = "raw failure line 1\nraw failure line 2".to_string();

        let resp = pb::SubmitPatchResponse {
            run_id: "r-cards".into(),
            state: pb::RunState::Failed as i32,
            steps: vec![
                pb::StepSummary {
                    step_id: "ok-step".into(),
                    state: pb::RunState::Passed as i32,
                    cache_hit: pb::CacheHitKind::CacheHitExactCas as i32,
                    duration_ms: 10,
                    exit_code: 0,
                    ..Default::default()
                },
                pb::StepSummary {
                    step_id: "fail-step".into(),
                    state: pb::RunState::Failed as i32,
                    cache_hit: pb::CacheHitKind::CacheHitNone as i32,
                    duration_ms: 25,
                    exit_code: 101,
                    ..Default::default()
                },
            ],
            distilled_diagnostics_json: vec![
                bundle,
                empty_bundle,
                trunc_only_bundle,
                five_frame_bundle,
                no_diag_key,
                plain,
            ],
            ..Default::default()
        };

        let color_lines =
            format_diagnostics_lines(&resp, StatusTone::Danger, TuiTheme { no_color: false });
        let joined: String = color_lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("Step: cargo-test"), "{joined}");
        assert!(
            joined.contains("src/lib.rs:42:9 [E0308] mismatched types"),
            "{joined}"
        );
        assert!(joined.contains("  in fn compute()"), "{joined}");
        assert!(joined.contains("  │ let x: u32 = \"nope\";"), "{joined}");
        assert!(joined.contains("  │ return x;"), "{joined}");
        assert!(joined.contains("  at f5"), "{joined}");
        assert!(!joined.contains("  at f6"), "{joined}");
        assert!(joined.contains("  ... (+2 frame(s))"), "{joined}");
        assert!(joined.contains("  hint: parse string to u32"), "{joined}");
        assert!(joined.contains("bare warning"), "{joined}");
        assert!(joined.contains("(empty diagnostic)"), "{joined}");
        assert!(
            joined.contains("... (+3 additional diagnostic(s) truncated)"),
            "{joined}"
        );
        assert!(
            joined.contains("... (+2 additional diagnostic(s) truncated)"),
            "{joined}"
        );
        // Only cargo-test (3) and trunc-only (2) emit truncated counts; 0-count bundles must not.
        assert_eq!(
            joined.matches("additional diagnostic(s) truncated").count(),
            2,
            "{joined}"
        );
        // trunc_only_bundle has diagnostics=[] and truncated_count=2: must NOT emit "(no diagnostic items)" twice.
        assert_eq!(
            joined.matches("(no diagnostic items)").count(),
            1,
            "{joined}"
        );
        // five_frame_bundle has exact 5 frames: must NOT emit extra frame overflow marker beyond the 7-frame card.
        assert_eq!(joined.matches("frame(s))").count(), 1, "{joined}");
        assert!(joined.contains("  at a5"), "{joined}");
        assert!(joined.contains(r#"{"ok":true}"#), "{joined}");
        assert!(joined.contains("raw failure line 1"), "{joined}");
        assert!(joined.contains("raw failure line 2"), "{joined}");
        // Exact separator count: 6 entries => 5 separators (idx 1..=5, never idx 0).
        assert_eq!(joined.matches("\n---\n").count(), 5, "{joined}");
        assert!(!joined.starts_with("---"), "{joined}");

        // Verify color vs NO_COLOR rendering on table cells (including exact Exit cell fg colors).
        let mut term_color = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let mut st_color = TuiState {
            theme: TuiTheme { no_color: false },
            ..TuiState::default()
        };
        term_color
            .draw(|f| draw_run_ui_with_state(f, &resp, &mut st_color))
            .unwrap();
        let buf_color = term_color.backend().buffer();
        let has_green = buf_color.content.iter().any(|c| c.fg == Color::Green);
        let has_red = buf_color.content.iter().any(|c| c.fg == Color::Red);
        let has_cyan = buf_color.content.iter().any(|c| c.fg == Color::Cyan);
        assert!(has_green && has_red && has_cyan);

        let area_w = usize::from(buf_color.area.width);
        let find_cell_fg = |row_needle: &str, col_needle: &str| -> Color {
            for y in 0..usize::from(buf_color.area.height) {
                let row_cells = buf_color
                    .content
                    .get(y * area_w..(y + 1) * area_w)
                    .unwrap_or_default();
                let row_text: String = row_cells.iter().map(|c| c.symbol()).collect();
                if row_text.contains(row_needle) {
                    let col = row_text.rfind(col_needle).expect("column text present");
                    return row_cells.get(col).expect("cell present").fg;
                }
            }
            panic!("row containing {row_needle} not found");
        };
        assert_eq!(find_cell_fg("ok-step", "0"), Color::Reset);
        assert_eq!(find_cell_fg("fail-step", "101"), Color::Red);

        let mut term_nc = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let mut st_nc = TuiState {
            theme: TuiTheme { no_color: true },
            ..TuiState::default()
        };
        term_nc
            .draw(|f| draw_run_ui_with_state(f, &resp, &mut st_nc))
            .unwrap();
        let buf_nc = term_nc.backend().buffer();
        assert!(
            buf_nc
                .content
                .iter()
                .all(|c| c.fg == Color::Reset && c.bg == Color::Reset)
        );
    }

    #[test]
    fn issue_305_format_diagnostics_lines_toggles_eval_verdicts_section() {
        let diag_json = serde_json::json!({
            "step_id": "test",
            "tool": "cargo",
            "diagnostics": [{"severity": "error", "message": "boom"}],
            "truncated_count": 0
        })
        .to_string();
        let theme = TuiTheme { no_color: true };

        let without_evals = pb::SubmitPatchResponse {
            state: pb::RunState::Failed as i32,
            distilled_diagnostics_json: vec![diag_json.clone()],
            eval_verdicts: vec![],
            ..pb::SubmitPatchResponse::default()
        };
        let lines_no_evals = format_diagnostics_lines(&without_evals, StatusTone::Danger, theme);
        let text_no_evals: String = lines_no_evals
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text_no_evals.contains("boom"), "{text_no_evals}");
        assert!(!text_no_evals.contains("Evals:"), "{text_no_evals}");

        let with_evals = pb::SubmitPatchResponse {
            state: pb::RunState::Failed as i32,
            distilled_diagnostics_json: vec![diag_json],
            eval_verdicts: vec![
                pb::EvalVerdictSummary {
                    eval_id: "ok-eval".into(),
                    model: "m1".into(),
                    passed: true,
                    score: 0.95,
                    reasoning: "all good".into(),
                },
                pb::EvalVerdictSummary {
                    eval_id: "bad-eval".into(),
                    model: "m2".into(),
                    passed: false,
                    score: 0.2,
                    reasoning: "missed auth check".into(),
                },
            ],
            ..pb::SubmitPatchResponse::default()
        };
        let lines_with_evals = format_diagnostics_lines(&with_evals, StatusTone::Danger, theme);
        let text_with_evals: String = lines_with_evals
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text_with_evals.contains("boom"), "{text_with_evals}");
        assert!(
            text_with_evals.contains("Evals: 1/2 passed"),
            "{text_with_evals}"
        );
        assert!(
            text_with_evals.contains("FAIL bad-eval (model=m2 score=0.20): missed auth check"),
            "{text_with_evals}"
        );
    }

    #[test]
    fn issue_337_tui_renders_advisory_failures_as_warnings() {
        assert!(is_terminal_state(pb::RunState::AdvisoryFailed as i32));
        assert!(!is_terminal_state(pb::RunState::Running as i32));
        assert!(!is_terminal_state(pb::RunState::Queued as i32));
        assert_eq!(
            format_step_state_label(pb::RunState::AdvisoryFailed as i32, true),
            "AdvWarn"
        );
        assert_eq!(
            format_step_state_label(pb::RunState::AdvisoryFailed as i32, false),
            "Advisory"
        );
        assert_eq!(
            classify_step_state(pb::RunState::AdvisoryFailed as i32),
            StatusTone::Warn
        );

        let resp = pb::SubmitPatchResponse {
            run_id: "r-adv".into(),
            state: pb::RunState::Passed as i32,
            patch_to_feedback_ms: 42,
            steps: vec![pb::StepSummary {
                step_id: "mut-adv".into(),
                state: pb::RunState::AdvisoryFailed as i32,
                cache_hit: pb::CacheHitKind::CacheHitNone as i32,
                duration_ms: 15,
                exit_code: 2,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:adv".into(),
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: String::new(),
                l1_cache_hits: 0,
                blobs_fetched: 0,
                advisory: true,
                queue_wait_ms: 0,
            }],
            ..pb::SubmitPatchResponse::default()
        };
        assert_eq!(
            classify_run_status(&resp),
            (StatusTone::Warn, "Passed (1 advisory)".into())
        );
        assert_eq!(
            format_empty_diagnostics_notice(&resp, StatusTone::Warn),
            "Run passed with advisory step warning(s) — inspect step logs above."
        );
        let passed_no_adv = pb::SubmitPatchResponse {
            run_id: "r-ok".into(),
            state: pb::RunState::Passed as i32,
            ..pb::SubmitPatchResponse::default()
        };
        assert_eq!(
            classify_run_status(&passed_no_adv),
            (StatusTone::Ok, "Passed".into())
        );
        assert_eq!(
            format_empty_diagnostics_notice(&passed_no_adv, StatusTone::Warn),
            "Run has not passed yet (queued, running, or unspecified state)."
        );
        let queued_with_adv = pb::SubmitPatchResponse {
            run_id: "r-q".into(),
            state: pb::RunState::Queued as i32,
            steps: resp.steps.clone(),
            ..pb::SubmitPatchResponse::default()
        };
        assert_eq!(
            format_empty_diagnostics_notice(&queued_with_adv, StatusTone::Warn),
            "Run has not passed yet (queued, running, or unspecified state)."
        );

        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = TuiState::default();
        terminal
            .draw(|f| draw_run_ui_with_state(f, &resp, &mut state))
            .unwrap();
        let buf = terminal.backend().buffer();
        let rendered: String = (0..24)
            .map(|y| {
                (0..100)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<Vec<_>>()
                    .join("")
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(rendered.contains("Passed (1 advisory)"), "{rendered}");
        assert!(rendered.contains("Advisory"), "{rendered}");
        assert!(
            rendered.contains("Run passed with advisory step warning(s)"),
            "{rendered}"
        );
        // Verify exit_code cell for mut-adv uses yellow (Warn) rather than red (Danger),
        // and blocking failures keep red (Danger).
        let mut found_yellow_exit = false;
        let mut found_red_exit = false;
        let mut mixed = resp.clone();
        mixed.steps.push(pb::StepSummary {
            step_id: "blk-fail".into(),
            state: pb::RunState::Failed as i32,
            cache_hit: pb::CacheHitKind::CacheHitNone as i32,
            duration_ms: 10,
            exit_code: 3,
            flaky_detected: false,
            raw_log_cas_hash: "sha256:blk".into(),
            runner_backend: "local".into(),
            vm_boot_ms: 0,
            worker_id: String::new(),
            l1_cache_hits: 0,
            blobs_fetched: 0,
            advisory: false,
            queue_wait_ms: 0,
        });
        terminal
            .draw(|f| draw_run_ui_with_state(f, &mixed, &mut state))
            .unwrap();
        let buf_mixed = terminal.backend().buffer();
        for y in 0..24 {
            let line: String = (0..100).map(|x| buf_mixed[(x, y)].symbol()).collect();
            if line.contains("mut-adv")
                && let Some(col) = line.chars().enumerate().filter(|&(_, c)| c == '2').last()
            {
                found_yellow_exit = buf_mixed[(col.0 as u16, y)].fg == Color::Yellow;
            }
            if line.contains("blk-fail")
                && let Some(col) = line.chars().enumerate().filter(|&(_, c)| c == '3').last()
            {
                found_red_exit = buf_mixed[(col.0 as u16, y)].fg == Color::Red;
            }
        }
        assert!(
            found_yellow_exit,
            "expected advisory exit code cell to render in Warn yellow"
        );
        assert!(
            found_red_exit,
            "expected blocking failure exit code cell to render in Danger red"
        );
    }
}
