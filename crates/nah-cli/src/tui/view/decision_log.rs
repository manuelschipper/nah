use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{List, ListItem, ListState};

use crate::records::{detail_field, short_time};
use crate::tui::app::{App, Outcome, deciding_rules};

use super::panes::{SELECTED_ROW_STYLE, list_pane_block, render_details_pane};
use super::{OUTCOME_WIDTH, RULE_WIDTH};

/// The decision log shows filtered rows and the selected explanation. Its outcome counts cover the loaded window.
pub(super) fn render_decision_log(
    frame: &mut Frame<'_>,
    app: &App,
    list_area: Rect,
    detail_area: Rect,
    padding: u16,
) {
    let records = app.filtered_log();
    let runtime_width = records
        .iter()
        .map(|record| record.runtime_label.chars().count())
        .max()
        .unwrap_or(0)
        .max(11);
    let dim = Style::new().add_modifier(Modifier::DIM);
    // The date is the same on every row of most windows, so it is shown only
    // when the window spans more than one day.
    let window = app.log_window();
    let one_day = window.first().map(|record| record.timestamp.get(..10))
        == window.last().map(|record| record.timestamp.get(..10));
    let items = records
        .iter()
        .map(|record| {
            let (outcome, style) = match Outcome::of(record) {
                Outcome::Block => (
                    "BLOCK",
                    Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
                ),
                Outcome::Delegate => ("delegate", Style::new().fg(Color::Yellow)),
                Outcome::Unavailable => ("unavailable", Style::new().fg(Color::Magenta)),
            };
            let time = short_time(&record.timestamp);
            let time = if one_day {
                time.rsplit(' ').next().unwrap_or_default().to_owned()
            } else {
                time
            };
            let mut spans = vec![
                Span::raw(format!("{time}  ")),
                Span::styled(format!("{outcome:<OUTCOME_WIDTH$} "), style),
                Span::styled(format!("{:<runtime_width$} ", record.runtime_label), dim),
            ];
            // A row leads with what decided the call; the command or effects
            // follow.
            let rules = deciding_rules(record);
            if rules.is_empty() {
                spans.push(Span::raw(record.row_text.clone()));
            } else {
                spans.push(Span::raw(format!("{rules:<RULE_WIDTH$}  ")));
                spans.push(Span::styled(record.row_text.clone(), dim));
            }
            ListItem::new(Line::from(spans))
        })
        .collect::<Vec<_>>();
    let (title, counts) = decision_log_titles(app, records.len());
    let counts_fit =
        title.chars().count() + counts.chars().count() + 4 <= usize::from(list_area.width);
    let mut block = list_pane_block(title, padding);
    if counts_fit {
        block = block.title(Line::from(counts).right_aligned());
    }
    let mut state =
        ListState::default().with_selected((!items.is_empty()).then_some(app.log_index));
    frame.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_style(SELECTED_ROW_STYLE)
            .highlight_symbol("> "),
        list_area,
        &mut state,
    );

    let Some(record) = app.selected_log() else {
        let text = Text::from(if app.log_window().is_empty() {
            "No decisions recorded."
        } else {
            "No decisions match the filter."
        });
        render_details_pane(
            frame,
            app,
            " Details ".to_owned(),
            text,
            detail_area,
            padding,
        );
        return;
    };
    let mut lines = record
        .explanation
        .lines()
        .map(|line| Line::from(line.to_owned()))
        .collect::<Vec<_>>();
    lines.insert(
        1.min(lines.len()),
        Line::from(detail_field("time:", &record.timestamp)),
    );
    render_details_pane(
        frame,
        app,
        " Details ".to_owned(),
        Text::from(lines),
        detail_area,
        padding,
    );
}

/// The decision list's title, and the outcome counts its border also shows
/// where both fit.
pub(super) fn decision_log_titles(app: &App, shown: usize) -> (String, String) {
    let title = format!(
        " Decisions ({}: {} of {}) ",
        log_scope(app),
        shown,
        app.log_window().len()
    );
    (title, format!(" {} ", outcome_counts(app)))
}

/// Outcome totals for the loaded window, zero counts omitted.
fn outcome_counts(app: &App) -> String {
    let counts = app
        .outcome_counts()
        .iter()
        .filter(|(_, count)| *count > 0)
        .map(|(outcome, count)| format!("{count} {}", outcome.name()))
        .collect::<Vec<_>>();
    if counts.is_empty() {
        "no decisions".to_owned()
    } else {
        counts.join(", ")
    }
}

/// The label shared by the decision log title and the footer outcome filter.
pub(super) fn outcome_filter_name(filter: Option<Outcome>) -> &'static str {
    filter.map_or("all", Outcome::name)
}

/// What narrowed the list, so the counts beside it can be read against it.
fn log_scope(app: &App) -> String {
    let mut scope = outcome_filter_name(app.log_filter).to_owned();
    if let Some(runtime) = &app.log_runtime_filter {
        scope.push_str(&format!(", {runtime}"));
    }
    if !app.log_search.is_empty() {
        scope.push_str(&format!(", /{}", app.log_search));
    }
    scope
}
