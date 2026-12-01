use ratatui::layout::Rect;
use ratatui::text::Line;

use super::{Spacing, wrapped_height};

/// Where a dialog of `text` goes, and its padding. Without margins its box
/// is two columns narrower than the terminal, at least `min_width` and at
/// most 84 wide; it keeps inside the margins, padded, at a width that wraps
/// its text to no more rows than that, and otherwise reaches into them.
/// Centred on the terminal, it is as tall as its text up to the terminal's
/// height, so it sits inside the margins whenever it fits there.
pub(super) fn dialog_area(
    text: &[Line<'_>],
    min_width: u16,
    spacing: Spacing,
    terminal: Rect,
) -> (Rect, u16) {
    let unspaced = terminal.width.saturating_sub(2).clamp(min_width, 84) - 2;
    let rows = wrapped_height(text, unspaced);
    let (text_width, padding) = [spacing.padding, 0]
        .into_iter()
        .map(|padding| {
            let room = spacing.content.width.saturating_sub(2 + 2 * padding);
            (unspaced.min(room), padding)
        })
        .find(|(width, _)| wrapped_height(text, *width) == rows)
        .unwrap_or((unspaced, 0));
    let height = u16::try_from(rows + 2)
        .unwrap_or(u16::MAX)
        .min(terminal.height);
    (
        centered_rect(text_width + 2 + 2 * padding, height, terminal),
        padding,
    )
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width: width.min(area.width),
        height: height.min(area.height),
    }
}
