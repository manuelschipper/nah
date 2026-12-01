use ratatui::style::{Color, Style};
use ratatui::text::Line;

use crate::tui::app::{App, MessageKind, Screen};

use super::decision_log::outcome_filter_name;
use super::guards::{guard_hint, guard_keys};

/// The key line of the active screen, then the latest message. Without one
/// the guards screen says what the selected row is doing and what Space
/// would do to it, and the other screens name the keys they all share.
pub(super) fn footer_lines(app: &App) -> Vec<Line<'static>> {
    let keys = match app.screen {
        Screen::Guards => format!("{}  Enter apply ({})", guard_keys(app), app.pending_count()),
        Screen::Runtimes => "f mode  i install/reinstall  u uninstall".into(),
        // Typing replaces the keymap, so the query stays visible even where the
        // list title is too narrow to show all of it.
        Screen::Log if app.log_search_editing => format!("/{}\u{2588}", app.log_search),
        Screen::Log => format!(
            "/ search  v outcome: {}  r runtime: {}  s summary",
            outcome_filter_name(app.log_filter),
            runtime_filter_name(app)
        ),
    };
    // While typing, q is a letter rather than the quit key.
    let idle = if app.log_search_editing {
        "Enter search  Esc cancel".to_owned()
    } else if app.screen == Screen::Guards {
        guard_hint(app)
    } else {
        "Tab screen  PgUp/PgDn details  R refresh  q quit".to_owned()
    };
    // Failed evaluations concern the whole log, not the selected decision,
    // so they stay in view below it; a message joins them rather than
    // replacing them.
    let failures = match (app.screen, &app.failure_summary) {
        (Screen::Log, Some(failures)) => Some(Line::styled(
            failures.display().trim_start_matches("nah: ").to_owned(),
            Style::new().fg(Color::Yellow),
        )),
        _ => None,
    };
    let message = app.message.as_ref().map(|message| {
        Line::styled(
            message.text.clone(),
            Style::new().fg(match message.kind {
                MessageKind::Info => Color::White,
                MessageKind::Warning => Color::Yellow,
                MessageKind::Success => Color::Green,
                MessageKind::Error => Color::Red,
            }),
        )
    });
    let mut lines = vec![Line::from(keys)];
    match (message, failures) {
        (None, None) => lines.push(Line::from(idle)),
        (message, failures) => lines.extend(message.into_iter().chain(failures)),
    }
    lines
}

fn runtime_filter_name(app: &App) -> &str {
    app.log_runtime_filter.as_deref().unwrap_or("all")
}
