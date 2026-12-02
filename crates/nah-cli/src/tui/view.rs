//! Rendering for the three-screen configuration and log UI.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Padding, Paragraph, Wrap};

use super::app::{App, Screen};
use confirmation::{compact_confirmation_action, render_confirmation};
use contextual_help::{help_title, render_contextual_help};
use decision_log::{decision_log_titles, render_decision_log};
use footer::footer_lines;
use guards::render_guards;
use log_summary::render_log_summary;
use runtimes::render_runtimes;
use status_notices::{
    nap_banner_room, other_version_nap_notice, render_nap_banner, status_row_height,
    stopped_custom_guards_notice, unhooked_notice,
};
use tab_bar::{render_tab_bar, tab_bar_form, tab_bar_labels};

mod confirmation;
mod contextual_help;
mod decision_log;
mod dialog_layout;
mod footer;
mod guards;
mod log_summary;
mod panes;
mod runtimes;
mod status_notices;
mod tab_bar;

/// Columns a log row spends on the deciding runtime: the longest name an
/// adapter stamps (`antigravity`) plus a separating space.
const RUNTIME_WIDTH: usize = 12;

/// Columns a log row spends on what happened to the call. `unavailable` is
/// longer and rare, and pushes the rest of its row right.
const OUTCOME_WIDTH: usize = 8;

/// Columns a log row keeps for the rule that decided the call, so what
/// follows lines up under most rule names; a longer name pushes it right.
const RULE_WIDTH: usize = 26;

/// Narrowest terminal that shows a list beside its details; below it the
/// two stack.
const SIDE_BY_SIDE_WIDTH: u16 = 80;

/// Smallest terminal that gets the full screens; below it only the
/// too-small notice renders.
const MIN_WIDTH: u16 = 50;
const MIN_HEIGHT: u16 = 14;

/// Rows the body keeps however much else a screen shows.
const MIN_BODY_HEIGHT: u16 = 7;

/// Blank columns kept left and right of every screen and dialog, and the
/// wider margin a terminal at least `ROOMY_WIDTH` columns wide gets.
const MARGIN_COLUMNS: u16 = 2;
const ROOMY_MARGIN_COLUMNS: u16 = 4;
const ROOMY_WIDTH: u16 = 120;

/// Blank rows kept above and below every screen, and the deeper margin a
/// terminal at least `ROOMY_HEIGHT` rows tall gets.
const MARGIN_ROWS: u16 = 1;
const ROOMY_MARGIN_ROWS: u16 = 2;
const ROOMY_HEIGHT: u16 = 40;

/// How many guards the blocked row of the log summary names at most.
const SUMMARY_GUARDS: usize = 3;

/// The room the screens keep around and inside their parts, decided once per
/// frame. Each kind of room is taken only from what the layout without it
/// leaves over, so a terminal too small to afford it shows that layout:
/// nothing it shows in full is cut, wrapped further or shortened.
#[derive(Clone, Copy)]
struct Spacing {
    /// The terminal less its outer margins, where screens and dialogs lay
    /// out.
    content: Rect,
    /// A blank row between the tab bar (with its notices) and the panels,
    /// and another between the panels and the key hints, or neither.
    gap: u16,
    /// Blank columns inside a panel's border, between it and the text.
    padding: u16,
    /// What the key bar adds to the screen's keys.
    key_bar: KeyBarForm,
}

/// How the key bar fills its rows, decided once per frame.
#[derive(Clone, Copy)]
struct KeyBarForm {
    /// A rule line above the keys, setting them apart from the panels.
    rule: bool,
    /// The keys every screen shares, below the screen's own.
    shared_keys: bool,
    /// Rows for the keys and the latest message, without the rule line.
    text_rows: u16,
}

impl KeyBarForm {
    /// The fullest form for a key bar that may take `room` rows on a screen
    /// `width` columns wide. The screen's keys and the latest message take
    /// up to four rows even where notices then give way, and more only from
    /// rows that are free; the rule line and then the shared keys take only
    /// rows still free after them.
    fn within(app: &App, width: u16, room: u16) -> Self {
        let rows = |shared_keys| {
            u16::try_from(footer_rows(app, width, shared_keys))
                .unwrap_or(u16::MAX)
                .max(2)
        };
        let essential = rows(false);
        let text_rows = essential.min(room.max(4));
        let free = room.saturating_sub(text_rows);
        let shared_rows = rows(true) - essential;
        let rule = free >= 1;
        // The shared keys come after the rule line's row; where a message
        // stands in for them they cost nothing.
        let shared_keys = shared_rows == 0 || (text_rows == essential && free > shared_rows);
        Self {
            rule,
            shared_keys,
            text_rows: text_rows + if shared_keys { shared_rows } else { 0 },
        }
    }

    /// Rows the whole key bar takes.
    fn height(self) -> u16 {
        u16::from(self.rule) + self.text_rows
    }
}

impl Spacing {
    fn new(app: &App, terminal: Rect) -> Self {
        let wanted_columns = if terminal.width >= ROOMY_WIDTH {
            ROOMY_MARGIN_COLUMNS
        } else {
            MARGIN_COLUMNS
        };
        let forms = width_forms(app);
        let full = forms(terminal.width);
        let columns = (0..=wanted_columns)
            .rev()
            .find(|columns| {
                terminal
                    .width
                    .checked_sub(2 * columns)
                    .is_some_and(|width| width >= MIN_WIDTH && full.kept_by(&forms(width)))
            })
            .unwrap_or(0);
        let width = terminal.width - 2 * columns;
        let above = height_above_body(app, width);
        let key_bar = KeyBarForm::within(
            app,
            width,
            terminal.height.saturating_sub(above + MIN_BODY_HEIGHT),
        );
        let needed = (above + key_bar.height() + MIN_BODY_HEIGHT).max(MIN_HEIGHT);
        let spare = terminal.height.saturating_sub(needed);
        let wanted_rows = if terminal.height >= ROOMY_HEIGHT {
            ROOMY_MARGIN_ROWS
        } else {
            MARGIN_ROWS
        };
        let rows = wanted_rows.min(spare / 2);
        Self {
            content: Rect {
                x: terminal.x + columns,
                y: terminal.y + rows,
                width,
                height: terminal.height - 2 * rows,
            },
            gap: u16::from(spare - 2 * rows >= 2),
            padding: u16::from(columns > 0),
            key_bar,
        }
    }
}

/// What a row `width` columns wide shows of each one-row text that a
/// narrower screen shortens or drops, and the rows the key hints wrap to.
struct WidthForms {
    tabs: (bool, bool),
    notice_fits: Option<bool>,
    nap_banner: Option<String>,
    log_counts_fit: Option<bool>,
    footer_rows: usize,
}

impl WidthForms {
    /// Whether `inset` shows everything `self`, the full width's forms,
    /// does: the key hints may wrap further only within the rows they may
    /// take.
    fn kept_by(&self, inset: &Self) -> bool {
        inset.tabs == self.tabs
            && inset.notice_fits == self.notice_fits
            && inset.nap_banner == self.nap_banner
            && inset.log_counts_fit == self.log_counts_fit
            && inset.footer_rows <= self.footer_rows.max(4)
    }
}

/// The forms of `app`'s current screen, for any width.
fn width_forms(app: &App) -> impl Fn(u16) -> WidthForms {
    let labels = tab_bar_labels(app);
    let notice = unhooked_notice(app);
    let nap = app.nap.clone();
    // The decision list spans the content width.
    let log_title = (app.screen == Screen::Log).then(|| {
        let (title, counts) = decision_log_titles(app, app.filtered_log().len());
        title.chars().count() + counts.chars().count() + 4
    });
    move |width| WidthForms {
        tabs: tab_bar_form(&labels, usize::from(width)),
        notice_fits: notice
            .as_ref()
            .map(|notice| notice.chars().count() <= usize::from(width)),
        nap_banner: nap.as_ref().map(|nap| nap.banner(nap_banner_room(width))),
        log_counts_fit: log_title.map(|needed| needed <= usize::from(width)),
        footer_rows: footer_rows(app, width, true),
    }
}

/// Rows a screen `width` columns wide spends above its body: the tab bar
/// and its notices in full.
fn height_above_body(app: &App, width: u16) -> u16 {
    1 + status_row_height(app)
        + other_version_nap_notice(app).map_or(0, |notice| {
            u16::try_from(notice.line_count(width.saturating_sub(2))).unwrap_or(u16::MAX)
        })
        + stopped_custom_guards_notice(app).map_or(0, |notice| {
            u16::try_from(notice.line_count(width)).unwrap_or(u16::MAX)
        })
}

/// Rows the key bar and messages fill on a screen `width` columns wide,
/// inside the footer's padding. A row too long for the terminal wraps
/// instead of being cut.
fn footer_rows(app: &App, width: u16, shared_keys: bool) -> usize {
    let width = width.saturating_sub(2);
    wrapped_height(&footer_lines(app, width, shared_keys), width)
}

/// Lay out a whole frame, drawing the open help last so it covers other dialogs.
pub(crate) fn render_tui(frame: &mut Frame<'_>, app: &App) {
    if frame.area().width < MIN_WIDTH || frame.area().height < MIN_HEIGHT {
        render_too_small(frame, app);
        return;
    }
    let spacing = Spacing::new(app, frame.area());
    let area = spacing.content;
    let footer_height = spacing.key_bar.height();
    // With nothing hooked a nap pauses nothing, so that notice comes first.
    let status_row_height = status_row_height(app);
    let other_version = other_version_nap_notice(app);
    let other_version_height = other_version.as_ref().map_or(0, |notice| {
        u16::try_from(notice.line_count(area.width.saturating_sub(2)))
            .unwrap_or(u16::MAX)
            .min(
                area.height
                    .saturating_sub(1 + status_row_height + MIN_BODY_HEIGHT + footer_height)
                    .max(1),
            )
    });
    let notice_height = status_row_height + other_version_height;
    let stopped = stopped_custom_guards_notice(app);
    let stopped_height = stopped.as_ref().map_or(0, |notice| {
        u16::try_from(notice.line_count(area.width))
            .unwrap_or(u16::MAX)
            .min(
                area.height
                    .saturating_sub(1 + notice_height + MIN_BODY_HEIGHT + footer_height)
                    .max(1),
            )
    });
    let areas = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(notice_height),
            Constraint::Length(stopped_height),
            Constraint::Length(spacing.gap),
            Constraint::Min(MIN_BODY_HEIGHT),
            Constraint::Length(spacing.gap),
            Constraint::Length(footer_height),
        ])
        .split(area);
    render_tab_bar(frame, app, areas[0]);
    let [status_area, other_version_area] = Layout::vertical([
        Constraint::Length(status_row_height),
        Constraint::Length(other_version_height),
    ])
    .areas(areas[1]);
    if let Some(notice) = unhooked_notice(app) {
        frame.render_widget(
            Paragraph::new(notice)
                .style(Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            status_area,
        );
    } else if let Some(nap) = &app.nap {
        render_nap_banner(frame, nap, status_area);
    }
    if let Some(notice) = other_version {
        frame.render_widget(notice, other_version_area);
    }
    if let Some(stopped) = stopped {
        frame.render_widget(stopped, areas[2]);
    }
    let body_area = areas[4];
    let body = if app.screen == Screen::Log {
        // A decision row carries more than a narrow list can show, so the log
        // keeps the full width and puts the selected decision underneath.
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(3),
                Constraint::Length((body_area.height * 2 / 5).clamp(5, 14)),
            ])
            .split(body_area)
    } else if frame.area().width < SIDE_BY_SIDE_WIDTH {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
            .split(body_area)
    } else {
        // Wide enough for the longest rule name with its marker, and no wider
        // than that needs: the rest goes to the details. Padding widens the
        // pane rather than narrowing its rows.
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Length((area.width * 43 / 100).clamp(42, 50) + spacing.padding),
                Constraint::Min(1),
            ])
            .split(body_area)
    };
    let padding = spacing.padding;
    match app.screen {
        Screen::Guards => render_guards(frame, app, body[0], body[1], padding),
        Screen::Runtimes => render_runtimes(frame, app, body[0], body[1], padding),
        Screen::Log => render_decision_log(frame, app, body[0], body[1], padding),
    }
    // Untrimmed, so continued key rows keep the indent that lines them up
    // under the first key, as `wrapped_height` measures them.
    frame.render_widget(
        Paragraph::new(footer_lines(
            app,
            areas[6].width.saturating_sub(2),
            spacing.key_bar.shared_keys,
        ))
        .block(
            Block::default()
                .borders(if spacing.key_bar.rule {
                    Borders::TOP
                } else {
                    Borders::NONE
                })
                .padding(Padding::horizontal(1)),
        )
        .wrap(Wrap { trim: false }),
        areas[6],
    );
    if let Some(confirmation) = &app.confirmation {
        render_confirmation(frame, app, confirmation, spacing);
    }
    if app.summary_open {
        render_log_summary(frame, app, spacing);
    }
    if app.help_open {
        render_contextual_help(frame, app, spacing);
    }
}

fn render_too_small(frame: &mut Frame<'_>, app: &App) {
    let pending = app.pending_count();
    let text = if app.help_open {
        format!(
            "nah help \u{2014} {}\n\nResize to at least 50x14 for contextual help.\n\n? or Esc close",
            help_title(app.screen)
        )
    } else if let Some(confirmation) = &app.confirmation {
        let action = compact_confirmation_action(confirmation);
        format!("nah\n\n{action}\n\nResize to at least 50x14 for details.")
    } else {
        format!(
            "nah\n\nTerminal too small. Resize to at least 50x14.\n\n{pending} pending change(s)  ? help  q quit"
        )
    };
    frame.render_widget(
        Paragraph::new(text)
            .block(Block::default().borders(Borders::ALL))
            .wrap(Wrap { trim: false }),
        frame.area(),
    );
}

/// Lines `content` occupies once wrapped into `width` columns.
fn wrapped_height(content: &[Line<'_>], width: u16) -> usize {
    Paragraph::new(content.to_vec())
        .wrap(Wrap { trim: false })
        .line_count(width.max(1))
}

#[cfg(test)]
mod tests;
