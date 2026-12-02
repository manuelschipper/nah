use ratatui::Frame;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph, Wrap};

use crate::tui::app::{App, SummaryRow};

use super::dialog_layout::dialog_area;
use super::{SUMMARY_GUARDS, Spacing};

/// What the log summary gives beside its counts.
#[derive(Clone, Copy)]
struct SummaryForm {
    /// How many of the guards that blocked most it names.
    guards: usize,
    /// Whether they get a line of their own under the blocked row, where
    /// they fit even after a wide count and label.
    guards_below: bool,
    /// Whether the not-fully-checked row says what its calls came to.
    details: bool,
}

/// The log summary over the log screen: every call the retained log
/// holds, in disjoint rows that add up to the total. Where the blocked
/// row's guards do not fit beside it, they move to a line of their own; a
/// terminal too narrow even for that drops them one at a time from the
/// last, then the other rows' details.
pub(super) fn render_log_summary(frame: &mut Frame<'_>, app: &App, spacing: Spacing) {
    // The widest text `dialog_area` gives a dialog, reaching into the
    // margins without padding when it must.
    let room = usize::from(frame.area().width.saturating_sub(2).clamp(40, 84) - 2);
    let beside = SummaryForm {
        guards: SUMMARY_GUARDS,
        guards_below: false,
        details: true,
    };
    let below = (0..=SUMMARY_GUARDS).rev().map(|guards| SummaryForm {
        guards,
        guards_below: true,
        details: true,
    });
    let bare = SummaryForm {
        guards: 0,
        guards_below: false,
        details: false,
    };
    let text = std::iter::once(beside)
        .chain(below)
        .chain([bare])
        .map(|form| summary_lines(app, form))
        .find(|lines| lines.iter().all(|line| line.width() <= room))
        .unwrap_or_else(|| summary_lines(app, bare));
    let (area, padding) = dialog_area(&text, 40, spacing, frame.area());
    frame.render_widget(Clear, area);
    frame.render_widget(
        Paragraph::new(text)
            .block(
                Block::default()
                    .title(" Summary ")
                    .title_bottom(
                        Line::styled(" s or Esc close ", Style::new().add_modifier(Modifier::DIM))
                            .right_aligned(),
                    )
                    .borders(Borders::ALL)
                    .padding(Padding::horizontal(padding))
                    .border_style(Style::new().fg(Color::Cyan)),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
}

/// The summary's lines in `form`.
fn summary_lines(app: &App, form: SummaryForm) -> Vec<Line<'static>> {
    let summary = &app.log_summary;
    if app.log_unreadable.is_some() {
        // The footer says why.
        return vec![Line::from("nah could not read its decision log.")];
    }
    if summary.calls == 0 {
        return vec![Line::from("nah has not judged a call yet.")];
    }
    let dim = Style::new().add_modifier(Modifier::DIM);
    let mut lines = vec![Line::styled(
        format!(
            "nah recorded {} {}",
            summary.calls,
            if summary.calls == 1 { "call" } else { "calls" }
        ),
        Style::new().add_modifier(Modifier::BOLD),
    )];
    let rows = app.summary_rows();
    let count_width = rows
        .iter()
        .map(|(_, count)| count.to_string().len())
        .max()
        .unwrap_or_default();
    let label_width = rows
        .iter()
        .map(|(row, _)| row.label().len())
        .max()
        .unwrap_or_default();
    for (row, count) in rows {
        let guards = (row == SummaryRow::Blocked && form.guards > 0)
            .then(|| blocking_guards(app, form.guards))
            .filter(|guards| !guards.is_empty());
        let detail = match row {
            SummaryRow::Ran => None,
            SummaryRow::Blocked => guards.clone().filter(|_| !form.guards_below),
            SummaryRow::NotFullyChecked => unchecked_outcomes(app).filter(|_| form.details),
        };
        let mut spans = vec![Span::raw(format!(
            "  {count:>count_width$}  {:<label_width$}",
            row.label()
        ))];
        if let Some(detail) = detail.filter(|detail| !detail.is_empty()) {
            spans.push(Span::styled(format!("  {detail}"), dim));
        }
        lines.push(Line::from(spans));
        if let Some(guards) = guards.filter(|_| form.guards_below) {
            lines.push(Line::styled(
                format!("  {:count_width$}  {guards}", ""),
                dim,
            ));
        }
    }
    lines
}

/// The `limit` guards that blocked most, busiest first.
fn blocking_guards(app: &App, limit: usize) -> String {
    let mut guards = app.log_summary.blocking_guards.iter().collect::<Vec<_>>();
    guards.sort_by(|left, right| right.1.cmp(left.1).then(left.0.cmp(right.0)));
    guards
        .iter()
        .take(limit)
        .map(|(guard, count)| format!("{guard} {count}"))
        .collect::<Vec<_>>()
        .join(" \u{b7} ")
}

/// Recorded verdicts for failed evaluations. An unavailable decision only
/// contributes to the failure count.
fn unchecked_outcomes(app: &App) -> Option<String> {
    let failures = app.failure_summary.as_ref()?;
    Some(
        [
            (failures.let_run, "delegated"),
            (failures.blocked, "blocked"),
        ]
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, outcome)| format!("{count} {outcome}"))
        .collect::<Vec<_>>()
        .join(" \u{b7} "),
    )
}

#[cfg(test)]
mod tests;
