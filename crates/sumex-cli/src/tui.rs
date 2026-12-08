use anyhow::Result;
use crossterm::event::{self, Event, KeyCode};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};
use std::io;
use std::time::Duration;

use crate::pb;

pub fn render_run_tui(resp: &pb::SubmitPatchResponse) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    crossterm::execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    loop {
        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Percentage(45),
                    Constraint::Percentage(45),
                    Constraint::Length(1),
                ])
                .split(f.area());

            let state_str = pb::RunState::try_from(resp.state)
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|_| "UNKNOWN".into());
            let state_color = if resp.state == pb::RunState::Passed as i32 {
                Color::Green
            } else {
                Color::Red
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
                    state_str,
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
            f.render_widget(header, chunks[0]);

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
            f.render_widget(table, chunks[1]);

            let diag_text = if resp.distilled_diagnostics_json.is_empty() {
                "No errors — all steps passed!".to_string()
            } else {
                resp.distilled_diagnostics_json.join("\n---\n")
            };
            let diag = Paragraph::new(diag_text).wrap(Wrap { trim: false }).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Distilled Diagnostics"),
            );
            f.render_widget(diag, chunks[2]);

            let footer = Paragraph::new("Press 'q' or Esc to exit TUI")
                .style(Style::default().fg(Color::DarkGray));
            f.render_widget(footer, chunks[3]);
        })?;

        if event::poll(Duration::from_millis(100))?
            && let Event::Key(k) = event::read()?
            && matches!(k.code, KeyCode::Char('q') | KeyCode::Esc)
        {
            break;
        }
    }

    disable_raw_mode()?;
    crossterm::execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}
