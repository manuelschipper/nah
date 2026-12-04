use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::tui::app::{App, Screen};

/// One row: the product name, the three tabs with the open one bracketed, and
/// the help key. A terminal too narrow for all of it drops the name and the
/// gaps, then the help key.
pub(super) fn render_tab_bar(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let labels = tab_bar_labels(app);
    let width = usize::from(area.width);
    let (roomy, help) = tab_bar_form(&labels, width);
    let mut spans = Vec::new();
    if roomy {
        spans.push(Span::styled(
            " nah  ",
            Style::new().add_modifier(Modifier::BOLD),
        ));
    }
    for (screen, label) in labels {
        spans.push(if screen == app.screen {
            Span::styled(
                format!("[{label}]"),
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            )
        } else {
            Span::raw(format!(" {label} "))
        });
        if roomy {
            spans.push(Span::raw(" "));
        }
    }
    if help {
        let used = spans.iter().map(Span::width).sum::<usize>();
        spans.push(Span::raw(" ".repeat(width - used - TAB_HELP.len() - 1)));
        spans.push(Span::styled(
            TAB_HELP,
            Style::new().add_modifier(Modifier::DIM),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

const TAB_HELP: &str = "? help";

/// The tab labels carry staged guard changes and unread blocks.
pub(super) fn tab_bar_labels(app: &App) -> [(Screen, String); 3] {
    [
        (
            Screen::Guards,
            tab_label(
                &format!("{} Guards", Screen::Guards.key()),
                app.pending_count(),
                '*',
            ),
        ),
        (
            Screen::Runtimes,
            format!("{} Runtimes", Screen::Runtimes.key()),
        ),
        (
            Screen::Log,
            tab_label(&format!("{} Log", Screen::Log.key()), app.new_blocks, '!'),
        ),
    ]
}

/// Which parts of the tab bar a row `width` columns wide shows besides the
/// tabs: the product name with the gaps, and the help key.
pub(super) fn tab_bar_form(labels: &[(Screen, String)], width: usize) -> (bool, bool) {
    let tabs_width = labels
        .iter()
        .map(|(_, label)| label.chars().count() + 2)
        .sum::<usize>();
    let roomy = " nah  ".len() + tabs_width + labels.len() + TAB_HELP.len() + 2 <= width;
    let used = if roomy {
        " nah  ".len() + tabs_width + labels.len()
    } else {
        tabs_width
    };
    (roomy, used + TAB_HELP.len() < width)
}

/// `marker` separates staged changes (`*`) from unread block decisions (`!`).
fn tab_label(name: &str, count: usize, marker: char) -> String {
    if count == 0 {
        name.to_owned()
    } else {
        format!("{name} ({count}{marker})")
    }
}
