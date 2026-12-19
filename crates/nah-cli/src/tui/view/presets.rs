use ratatui::Frame;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph, Wrap};

use crate::guard_presets::guard_presets;
use crate::tui::app::{App, MessageKind, RuleReason};

use super::Spacing;
use super::dialog_layout::dialog_area;
use super::panes::SELECTED_ROW_STYLE;

/// Renders the intent presets overlay on the Guards screen: lists every preset
/// from `guards/presets.toml` with how many of its rules are on, and displays
/// the selected preset's exact rule switches and reasons before and after
/// staging/applying.
pub(super) fn render_presets(frame: &mut Frame<'_>, app: &App, spacing: Spacing) {
    let text = preset_dialog_lines(app);
    let (area, padding) = dialog_area(&text, 54, spacing, frame.area());
    frame.render_widget(Clear, area);
    let paragraph = Paragraph::new(text).wrap(Wrap { trim: false });
    let lines = paragraph.line_count(area.width.saturating_sub(2 + 2 * padding));
    let visible = usize::from(area.height.saturating_sub(2));
    let limit = u16::try_from(lines.saturating_sub(visible)).unwrap_or(u16::MAX);
    app.dialog_scroll_limit.set(limit);
    app.dialog_page
        .set(u16::try_from(visible.saturating_sub(1).max(1)).unwrap_or(u16::MAX));
    let scroll = app.dialog_scroll.min(limit);
    let dim = Style::new().add_modifier(Modifier::DIM);
    let mut block = Block::default()
        .title(" Intent presets ")
        .title_bottom(Line::styled(
            " \u{2191}/\u{2193} select \u{b7} Space/Enter stage \u{b7} Esc close ",
            dim,
        ))
        .borders(Borders::ALL)
        .padding(Padding::horizontal(padding))
        .border_style(Style::new().fg(Color::Cyan));
    if scroll > 0 {
        block = block.title_bottom(Line::styled(" \u{2191} PgUp ", dim));
    }
    if scroll < limit {
        block = block.title_bottom(Line::styled(" \u{2193} PgDn more ", dim).right_aligned());
    }
    frame.render_widget(paragraph.block(block).scroll((scroll, 0)), area);
}

fn preset_dialog_lines(app: &App) -> Vec<Line<'static>> {
    let dim = Style::new().add_modifier(Modifier::DIM);
    let bold = Style::new().add_modifier(Modifier::BOLD);
    let pending_style = Style::new().fg(Color::Yellow);
    let presets = guard_presets();

    let mut lines = vec![
        Line::styled(
            "Presets add up and never turn a rule off. Close and press Enter on Guards to apply.",
            dim,
        ),
        Line::from(""),
    ];

    for (index, preset) in presets.iter().enumerate() {
        let selected = index == app.preset_index;
        let (on, total) = app.preset_rules_on(preset);
        let staged = if app.preset_has_pending(preset) {
            "*"
        } else {
            ""
        };
        let prefix = if selected { "> " } else { "  " };
        let row = format!(
            "{prefix}{} \u{2014} {}  ({on}/{total} on{staged})",
            preset.id, preset.title
        );
        lines.push(if selected {
            Line::styled(row, SELECTED_ROW_STYLE)
        } else {
            Line::from(row)
        });
    }

    if let Some(message) = &app.message {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            message.text.clone(),
            Style::new().fg(match message.kind {
                MessageKind::Info => Color::White,
                MessageKind::Warning => Color::Yellow,
                MessageKind::Success => Color::Green,
                MessageKind::Error => Color::Red,
            }),
        ));
    }

    if let Some(preset) = app.selected_preset() {
        lines.push(Line::from(""));
        lines.push(Line::styled(preset.summary.trim().to_owned(), bold));
        lines.push(Line::from(""));
        for member in &preset.rules {
            let on = app.rule_on(&member.rule);
            let paused = on && app.rule_reason(&member.rule) == Some(RuleReason::Napping);
            let pending = app.is_rule_pending(&member.rule);
            let staged = if pending { "*" } else { " " };
            let (marker, status) = if paused {
                ("[z]", "napping")
            } else if pending && on {
                ("[x]", "staged on")
            } else if on {
                ("[x]", "on")
            } else {
                ("[ ]", "off")
            };
            let marker_style = if pending || paused {
                pending_style
            } else if !on {
                dim
            } else {
                Style::default()
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{marker}{staged}"), marker_style),
                Span::raw(format!("{}  ", member.rule)),
                Span::styled(status, if pending { pending_style } else { dim }),
            ]));
            lines.push(Line::styled(format!("    {}", member.reason.trim()), dim));
        }
    }

    lines
}
