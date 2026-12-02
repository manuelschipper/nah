use std::borrow::Cow;

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use crate::tui::app::{App, MessageKind, Screen};

use super::decision_log::outcome_filter_name;
use super::guards::guard_keys;

/// The word that opens the key bar, so it reads as keys and not as prose.
const KEY_BAR_LABEL: &str = "Keys";

/// The key bar's label, in the content's own colour.
pub(super) const KEY_BAR_LABEL_STYLE: Style = Style::new().add_modifier(Modifier::BOLD);

/// A key cap, in the accent colour of the selected row and guard headings.
pub(super) const KEY_CAP_STYLE: Style = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);

/// What a key does, and the separator between keys: dimmer than the cap.
const KEY_ACTION_STYLE: Style = Style::new().add_modifier(Modifier::DIM);

/// One key of the key bar and what pressing it does now.
pub(super) struct KeyAction {
    key: &'static str,
    action: Cow<'static, str>,
}

impl KeyAction {
    pub(super) fn new(key: &'static str, action: impl Into<Cow<'static, str>>) -> Self {
        Self {
            key,
            action: action.into(),
        }
    }
}

/// The key bar's rows, `width` columns wide: the active screen's keys under
/// the `Keys` label, then the latest message. Without one, and with
/// `shared_keys`, the keys every screen shares follow, lined up under the
/// screen's keys.
pub(super) fn footer_lines(app: &App, width: u16, shared_keys: bool) -> Vec<Line<'static>> {
    // Typing replaces the keys with the query, so it stays visible even
    // where the list title is too narrow to show all of it, and the keys
    // that end it; q is a letter rather than the quit key.
    let (first, shared) = if app.log_search_editing {
        let mut lines = vec![Line::from(format!("/{}\u{2588}", app.log_search))];
        lines.extend(key_bar(
            Some(KEY_BAR_LABEL),
            &[
                KeyAction::new("Enter", "search"),
                KeyAction::new("Esc", "cancel"),
            ],
            width,
        ));
        (lines, Vec::new())
    } else {
        (
            key_bar(Some(KEY_BAR_LABEL), &screen_keys(app), width),
            key_bar(
                None,
                &[
                    KeyAction::new("Tab", "screen"),
                    KeyAction::new("PgUp/PgDn", "details"),
                    KeyAction::new("R", "refresh"),
                    KeyAction::new("q", "quit"),
                ],
                width,
            ),
        )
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
    let mut lines = first;
    match (message, failures) {
        (None, None) if shared_keys => lines.extend(shared),
        (None, None) => {}
        (message, failures) => lines.extend(message.into_iter().chain(failures)),
    }
    lines
}

/// The keys that act on the active screen and its selected row.
fn screen_keys(app: &App) -> Vec<KeyAction> {
    match app.screen {
        Screen::Guards => {
            let mut keys = guard_keys(app);
            keys.push(KeyAction::new(
                "Enter",
                format!("apply ({})", app.pending_count()),
            ));
            keys
        }
        Screen::Runtimes => vec![
            KeyAction::new("f", "mode"),
            KeyAction::new("i", "install/reinstall"),
            KeyAction::new("u", "uninstall"),
        ],
        Screen::Log => vec![
            KeyAction::new("/", "search"),
            KeyAction::new(
                "v",
                format!("outcome: {}", outcome_filter_name(app.log_filter)),
            ),
            KeyAction::new("r", format!("runtime: {}", runtime_filter_name(app))),
            KeyAction::new("s", "summary"),
        ],
    }
}

/// The rows of one key bar `width` columns wide: `label`, or blank
/// columns as wide as it, then each key as a bracketed cap and its action,
/// separated by ` · `. A key that would cross the right edge starts a row
/// of its own, lined up under the first key, so a cap never parts from its
/// action.
fn key_bar(label: Option<&'static str>, keys: &[KeyAction], width: u16) -> Vec<Line<'static>> {
    let indent = KEY_BAR_LABEL.len() + 2;
    let lead = || Span::raw(" ".repeat(indent));
    let mut spans = match label {
        Some(label) => vec![
            Span::styled(label, KEY_BAR_LABEL_STYLE),
            Span::raw(" ".repeat(indent - label.len())),
        ],
        None => vec![lead()],
    };
    let mut rows = Vec::new();
    let mut used = indent;
    for (index, key) in keys.iter().enumerate() {
        let cap = Span::styled(format!("[{}]", key.key), KEY_CAP_STYLE);
        let action = Span::styled(format!(" {}", key.action), KEY_ACTION_STYLE);
        let separator = Span::styled(" \u{b7} ", KEY_ACTION_STYLE);
        let needed = cap.width() + action.width();
        if index > 0 && used + separator.width() + needed > usize::from(width) {
            rows.push(Line::from(std::mem::replace(&mut spans, vec![lead()])));
            used = indent;
        } else if index > 0 {
            used += separator.width();
            spans.push(separator);
        }
        used += needed;
        spans.extend([cap, action]);
    }
    rows.push(Line::from(spans));
    rows
}

fn runtime_filter_name(app: &App) -> &str {
    app.log_runtime_filter.as_deref().unwrap_or("all")
}
