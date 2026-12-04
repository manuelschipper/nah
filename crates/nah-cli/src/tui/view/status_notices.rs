use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Padding, Paragraph, Wrap};

use crate::nap::{NapMode, other_version_notice};
use crate::tui::app::{App, NapStatus, Screen};

/// A status row exists only while nothing is hooked or a nap runs, and
/// takes its row from the body.
pub(super) fn status_row_height(app: &App) -> u16 {
    u16::from(app.nothing_hooked() || app.nap.is_some())
}

/// The unhooked notice includes a shortcut hint on screens other than Runtimes.
pub(super) fn unhooked_notice(app: &App) -> Option<String> {
    app.nothing_hooked().then(|| {
        let mut notice = " No runtime is hooked: nah is checking nothing.".to_owned();
        if app.screen != Screen::Runtimes {
            notice.push_str(&format!(" Press {}.", Screen::Runtimes.key()));
        }
        notice
    })
}

/// A nap another Nah version wrote pauses nothing here, hooked or not. Its
/// notice sits below the status row, wrapped whole within its padding, and
/// leaves the body its minimum height.
pub(super) fn other_version_nap_notice(app: &App) -> Option<Paragraph<'static>> {
    (app.nap.is_none() && app.other_version_nap).then(|| {
        Paragraph::new(other_version_notice(&app.operator_command(&["nap"])))
            .style(Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD))
            .wrap(Wrap { trim: true })
            .block(Block::default().padding(Padding::horizontal(1)))
    })
}

/// The stopped custom guards notice appears only on the Guards tab and
/// can appear alongside either nap notice or the unhooked notice.
pub(super) fn stopped_custom_guards_notice(app: &App) -> Option<Paragraph<'static>> {
    app.stopped_custom_guards
        .as_deref()
        .filter(|_| app.screen == Screen::Guards)
        .map(|text| {
            Paragraph::new(text.to_owned())
                .style(Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD))
                .wrap(Wrap { trim: true })
                .block(Block::default().padding(Padding::horizontal(1)))
        })
}

const NAP_WAKE: &str = "w wake";

/// A paused installation is the one thing worth interrupting every screen for,
/// so the banner takes a full inverted row: the countdown and what is paused
/// on the left, the wake key on the right. The colour separates the kinds as
/// plainly as the text does, since `all` pauses far more.
pub(super) fn render_nap_banner(frame: &mut Frame<'_>, nap: &NapStatus, area: Rect) {
    let style = Style::new()
        .fg(Color::Black)
        .bg(match nap.mode {
            NapMode::SelfProtection | NapMode::Guards(_) => Color::Yellow,
            NapMode::All => Color::Red,
        })
        .add_modifier(Modifier::BOLD);
    let room = nap_banner_room(area.width);
    let text = nap.banner(room);
    let gap = room.saturating_sub(text.chars().count()) + 2;
    frame.render_widget(
        Paragraph::new(format!(" {text}{}{NAP_WAKE}", " ".repeat(gap))).style(style),
        area,
    );
}

/// Columns the nap banner's text may fill in a row `width` columns wide.
pub(super) fn nap_banner_room(width: u16) -> usize {
    usize::from(width).saturating_sub(NAP_WAKE.len() + 4)
}
