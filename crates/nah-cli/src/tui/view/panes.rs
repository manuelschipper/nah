use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Text};
use ratatui::widgets::{Block, Borders, Padding, Paragraph, Wrap};

use crate::tui::app::App;

/// The same selection treatment for the list pane on all three screens.
pub(super) const SELECTED_ROW_STYLE: Style = Style::new()
    .fg(Color::Black)
    .bg(Color::Cyan)
    .add_modifier(Modifier::BOLD);

/// A list pane: its rows start after the selection marker's column, so only
/// their right end needs padding off the border.
pub(super) fn list_pane_block<'a>(title: impl Into<Line<'a>>, padding: u16) -> Block<'a> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .padding(Padding::right(padding))
}

/// A screen's details: wrapped, scrolled by PgUp and PgDn, with the border
/// saying when there is more above or below.
pub(super) fn render_details_pane(
    frame: &mut Frame<'_>,
    app: &App,
    title: String,
    text: Text<'static>,
    area: Rect,
    padding: u16,
) {
    let paragraph = Paragraph::new(text).wrap(Wrap { trim: false });
    let lines = paragraph.line_count(area.width.saturating_sub(2 + 2 * padding));
    let visible = usize::from(area.height.saturating_sub(2));
    let limit = u16::try_from(lines.saturating_sub(visible)).unwrap_or(u16::MAX);
    app.detail_scroll_limit.set(limit);
    app.detail_page
        .set(u16::try_from(visible.saturating_sub(1).max(1)).unwrap_or(u16::MAX));
    let scroll = app.detail_scroll.min(limit);
    let dim = Style::new().add_modifier(Modifier::DIM);
    let mut block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .padding(Padding::horizontal(padding));
    if scroll > 0 {
        block = block.title_bottom(Line::styled(" PgUp ", dim));
    }
    if scroll < limit {
        block = block.title_bottom(Line::styled(" PgDn more ", dim).right_aligned());
    }
    frame.render_widget(paragraph.block(block).scroll((scroll, 0)), area);
}
