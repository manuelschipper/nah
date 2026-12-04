use ratatui::Frame;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph, Wrap};

use crate::nap::NapMode;
use crate::runtime::FailurePolicy;
use crate::tui::app::{App, Confirmation};

use super::Spacing;
use super::dialog_layout::dialog_area;

/// The confirmation dialog describes the pending action and its consequences before it runs.
/// The operator-command dialog can hold more commands than the terminal has
/// rows, so it scrolls, and its border says when there is more above or
/// below.
pub(super) fn render_confirmation(
    frame: &mut Frame<'_>,
    app: &App,
    confirmation: &Confirmation,
    spacing: Spacing,
) {
    let text = confirmation_lines(confirmation);
    let (area, padding) = dialog_area(&text, 40, spacing, frame.area());
    frame.render_widget(Clear, area);
    let paragraph = Paragraph::new(text).wrap(Wrap { trim: false });
    let block = Block::default()
        .borders(Borders::ALL)
        .padding(Padding::horizontal(padding))
        .border_style(Style::new().fg(Color::Yellow));
    let Confirmation::OperatorCommands { .. } = confirmation else {
        frame.render_widget(paragraph.block(block.title(" Confirm ")), area);
        return;
    };
    let lines = paragraph.line_count(area.width.saturating_sub(2 + 2 * padding));
    let visible = usize::from(area.height.saturating_sub(2));
    let limit = u16::try_from(lines.saturating_sub(visible)).unwrap_or(u16::MAX);
    app.dialog_scroll_limit.set(limit);
    app.dialog_page
        .set(u16::try_from(visible.saturating_sub(1).max(1)).unwrap_or(u16::MAX));
    let scroll = app.dialog_scroll.min(limit);
    let dim = Style::new().add_modifier(Modifier::DIM);
    let mut block = block
        .title(" Run from the operator account ")
        .title_bottom(Line::styled(" Esc close ", dim));
    if scroll > 0 {
        block = block.title_bottom(Line::styled(" \u{2191} PgUp ", dim));
    }
    if scroll < limit {
        block = block.title_bottom(Line::styled(" \u{2193} PgDn more ", dim).right_aligned());
    }
    frame.render_widget(paragraph.block(block).scroll((scroll, 0)), area);
}

fn confirmation_lines(confirmation: &Confirmation) -> Vec<Line<'static>> {
    match confirmation {
        Confirmation::ConfigureRuntime {
            name,
            install,
            failure_policy,
            configured,
            ..
        } => {
            if let Some(policy) = failure_policy {
                vec![
                    Line::styled(
                        format!(
                            "{} {name} {} {}?",
                            if *configured { "Switch" } else { "Install" },
                            if *configured { "to" } else { "with" },
                            policy.cli_name()
                        ),
                        Style::new().add_modifier(Modifier::BOLD),
                    ),
                    Line::from(if *configured {
                        "y switch  n cancel"
                    } else {
                        "y install  n cancel"
                    }),
                    Line::from(""),
                    Line::from(match policy {
                        FailurePolicy::Delegate => {
                            "Unfinished evaluations delegate, except those `nah docs configuration` lists."
                        }
                        FailurePolicy::Block => "Unfinished evaluations will block.",
                    }),
                    Line::from("Valid unknown calls still delegate in either mode."),
                    Line::from(""),
                    Line::from("Restart or reload the runtime after wiring changes."),
                ]
            } else {
                vec![
                    Line::styled(
                        if *install {
                            "Install or refresh runtime wiring?"
                        } else {
                            "Uninstall nah-owned runtime wiring?"
                        },
                        Style::new().add_modifier(Modifier::BOLD),
                    ),
                    Line::from(if *install {
                        "y install  n cancel"
                    } else {
                        "y uninstall  n cancel"
                    }),
                    Line::from(""),
                    Line::from(*name),
                    Line::from(if *install {
                        "This changes only nah-owned integration entries."
                    } else {
                        "Unrelated runtime configuration is preserved."
                    }),
                ]
            }
        }
        Confirmation::EndNap {
            mode,
            this_account,
            root_wake,
        } => {
            let sessions = if *this_account {
                "this account's sessions"
            } else {
                "every session"
            };
            let mut lines = vec![
                Line::styled(
                    if *this_account {
                        "End the nap for this account?"
                    } else {
                        "End the nap and restore enforcement?"
                    },
                    Style::new().add_modifier(Modifier::BOLD),
                ),
                Line::from("y wake  n cancel"),
                Line::from(""),
                Line::from(match mode {
                    NapMode::SelfProtection => {
                        format!("Self-protection resumes immediately, for {sessions}.")
                    }
                    NapMode::All => {
                        format!("All paused enforcement resumes immediately, for {sessions}.")
                    }
                    NapMode::Guards(_) => format!(
                        "Enforcement of the napped {} resumes immediately, for {sessions}.",
                        mode.scope()
                    ),
                }),
            ];
            if let Some(command) = root_wake {
                lines.push(Line::from(format!(
                    "`{command}` from the operator account ends the nap for every agent account."
                )));
            }
            lines
        }
        Confirmation::OperatorCommands { commands } => {
            let mut lines = vec![
                Line::from(
                    "This machine's nah is managed: only root changes its rules, naps and hooks, and this screen never runs sudo.",
                ),
                Line::from(""),
            ];
            match commands {
                Ok(commands) => {
                    lines.extend(commands.iter().map(|command| Line::from(command.clone())));
                }
                Err(reason) => lines.push(Line::from(reason.clone())),
            }
            lines
        }
        Confirmation::DiscardChanges { count } => vec![
            Line::styled(
                "Discard staged changes?",
                Style::new().add_modifier(Modifier::BOLD),
            ),
            Line::from("y discard and quit  n keep editing"),
            Line::from(""),
            Line::from(format!("{count} unapplied change(s) will be lost.")),
        ],
    }
}

/// Keep the confirmation action available below the full screen's size limit.
pub(super) fn compact_confirmation_action(confirmation: &Confirmation) -> &'static str {
    match confirmation {
        Confirmation::DiscardChanges { .. } => "y discard and quit  n cancel",
        Confirmation::ConfigureRuntime {
            failure_policy: Some(_),
            configured: true,
            ..
        } => "y switch  n cancel",
        Confirmation::ConfigureRuntime {
            failure_policy: Some(_),
            configured: false,
            ..
        } => "y install  n cancel",
        Confirmation::ConfigureRuntime { install, .. } if *install => "y install  n cancel",
        Confirmation::ConfigureRuntime { .. } => "y uninstall  n cancel",
        Confirmation::EndNap { .. } => "y wake  n cancel",
        Confirmation::OperatorCommands { .. } => "Esc close",
    }
}
