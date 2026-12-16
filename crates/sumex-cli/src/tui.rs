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
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};
use ratatui::{Frame, Terminal};
use std::io;
use std::panic::PanicHookInfo;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::pb;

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum PolicyTone {
    Clean,
    Review,
    Blocked,
}

fn classify_policy(resp: &pb::SubmitPatchResponse) -> (PolicyTone, String) {
    let decision = resp
        .policy
        .as_ref()
        .map(|p| p.decision.trim().to_ascii_uppercase())
        .unwrap_or_default();
    let is_blocked = resp.state == pb::RunState::BlockedByPolicy as i32 || decision == "BLOCK";
    let is_review = decision == "HUMAN_REVIEW_REQUIRED" || decision == "HUMANREVIEWREQUIRED";
    let is_failed =
        resp.state == pb::RunState::Failed as i32 || resp.state == pb::RunState::Cancelled as i32;

    if is_blocked {
        (PolicyTone::Blocked, "BLOCKED_BY_POLICY".into())
    } else if is_failed {
        let st = pb::RunState::try_from(resp.state)
            .map(|s| format!("{s:?}").to_ascii_uppercase())
            .unwrap_or_else(|_| "FAILED".into());
        (PolicyTone::Blocked, st)
    } else if is_review {
        (PolicyTone::Review, "HUMAN_REVIEW_REQUIRED".into())
    } else if resp.state == pb::RunState::Passed as i32 {
        (PolicyTone::Clean, "Passed".into())
    } else {
        let st = pb::RunState::try_from(resp.state)
            .map(|s| format!("{s:?}"))
            .unwrap_or_else(|_| "UNKNOWN".into());
        (PolicyTone::Review, st)
    }
}

fn format_diagnostics_fallback(resp: &pb::SubmitPatchResponse, tone: PolicyTone) -> String {
    if !resp.distilled_diagnostics_json.is_empty() {
        return resp.distilled_diagnostics_json.join("\n---\n");
    }
    match tone {
        PolicyTone::Blocked if resp.state == pb::RunState::BlockedByPolicy as i32 => {
            "Run BLOCKED_BY_POLICY — resolve policy violations above.".into()
        }
        PolicyTone::Blocked if resp.state == pb::RunState::Cancelled as i32 => {
            "Run CANCELLED before completion.".into()
        }
        PolicyTone::Blocked => {
            "Run FAILED — inspect step exit codes and server logs (no distilled diagnostics emitted).".into()
        }
        PolicyTone::Review => {
            let decision = resp
                .policy
                .as_ref()
                .map(|p| p.decision.as_str())
                .unwrap_or("");
            if decision.eq_ignore_ascii_case("HUMAN_REVIEW_REQUIRED")
                || decision.eq_ignore_ascii_case("HUMANREVIEWREQUIRED")
            {
                "HUMAN_REVIEW_REQUIRED — review policy findings above before merge.".into()
            } else {
                "Run has not passed yet (queued, running, or unspecified state).".into()
            }
        }
        PolicyTone::Clean => {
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

pub fn draw_run_ui(f: &mut Frame, resp: &pb::SubmitPatchResponse) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Min(7),
            Constraint::Min(6),
            Constraint::Length(1),
        ])
        .split(f.area());

    let (tone, header_status) = classify_policy(resp);
    let state_color = match tone {
        PolicyTone::Clean => Color::Green,
        PolicyTone::Review => Color::Yellow,
        PolicyTone::Blocked => Color::Red,
    };

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " SUMEX ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(" Run: {}  |  Status: ", resp.run_id)),
        Span::styled(
            header_status,
            Style::default()
                .fg(state_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  |  patch_to_feedback: {} ms",
            resp.patch_to_feedback_ms
        )),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Speculative Run"),
    );
    let [header_area, policy_area, table_area, diag_area, footer_area] = *chunks else {
        return;
    };
    f.render_widget(header, header_area);

    let policy_lines = if let Some(pol) = &resp.policy {
        let violations = if pol.violations.is_empty() {
            "none".to_string()
        } else {
            pol.violations.join("; ")
        };
        vec![
            Line::from(vec![
                Span::raw("Decision: "),
                Span::styled(
                    pol.decision.clone(),
                    Style::default()
                        .fg(state_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "  |  Risk: {}  |  Blast Radius: {:.2}",
                    pol.risk_level, pol.blast_radius_score
                )),
            ]),
            Line::from(format!("Violations: {violations}")),
        ]
    } else {
        vec![Line::from("Policy: (none)")]
    };
    let policy_widget = Paragraph::new(policy_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Policy Verdict"),
        );
    f.render_widget(policy_widget, policy_area);

    let rows = resp.steps.iter().map(|s| {
        let st = pb::RunState::try_from(s.state)
            .map(|x| format!("{x:?}"))
            .unwrap_or_default();
        let ch = pb::CacheHitKind::try_from(s.cache_hit)
            .map(|x| format!("{x:?}"))
            .unwrap_or_default();
        Row::new(vec![
            Cell::from(s.step_id.clone()),
            Cell::from(st),
            Cell::from(ch),
            Cell::from(format!("{} ms", s.duration_ms)),
            Cell::from(s.exit_code.to_string()),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Percentage(25),
            Constraint::Percentage(20),
            Constraint::Percentage(25),
            Constraint::Percentage(15),
            Constraint::Percentage(15),
        ],
    )
    .header(
        Row::new(["Step", "State", "Cache", "Duration", "Exit"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(Block::default().borders(Borders::ALL).title("DAG Steps"));
    f.render_widget(table, table_area);

    let diag_text = format_diagnostics_fallback(resp, tone);
    let diag = Paragraph::new(diag_text).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Distilled Diagnostics"),
    );
    f.render_widget(diag, diag_area);

    let footer = Paragraph::new("Press 'q', Esc, or Ctrl+C to exit TUI")
        .style(Style::default().fg(Color::DarkGray));
    f.render_widget(footer, footer_area);
}

fn run_tui_loop<B: Backend, P>(
    terminal: &mut Terminal<B>,
    resp: &pb::SubmitPatchResponse,
    mut poll_event: P,
) -> Result<()>
where
    <B as Backend>::Error: Send + Sync + 'static,
    P: FnMut() -> io::Result<Option<Event>>,
{
    loop {
        terminal.draw(|f| draw_run_ui(f, resp))?;
        if let Some(Event::Key(k)) = poll_event()?
            && is_exit_key(&k)
        {
            break;
        }
    }
    Ok(())
}

pub fn render_run_tui(resp: &pb::SubmitPatchResponse) -> Result<()> {
    let mut guard = TerminalGuard::enter(Arc::new(CrosstermLifecycle))?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    run_tui_loop(&mut terminal, resp, || {
        if event::poll(Duration::from_millis(100))? {
            Ok(Some(event::read()?))
        } else {
            Ok(None)
        }
    })?;

    guard.restore()?;
    Ok(())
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
            }],
            distilled_diagnostics_json: vec![],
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
            }),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 8,
            steps: vec![],
            distilled_diagnostics_json: vec![],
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
            }),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 14,
            steps: vec![],
            distilled_diagnostics_json: vec![],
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
}
