use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Text};
use ratatui::widgets::{List, ListItem, ListState};

use crate::commands::{LAST_MANAGED_DECISION_CAVEAT, RuntimeHookStatus};
use crate::runtime::FailurePolicy;
use crate::tui::app::{App, status_name};

use super::panes::{SELECTED_ROW_STYLE, list_pane_block, render_details_pane};

/// Runtime integrations show the inspected wiring and the next available failure mode action.
pub(super) fn render_runtimes(
    frame: &mut Frame<'_>,
    app: &App,
    list_area: Rect,
    detail_area: Rect,
    padding: u16,
) {
    let items = app
        .runtimes
        .iter()
        .map(|runtime| {
            let effective_status = runtime.effective_status();
            let (status, style) = match effective_status {
                Ok(status) => (
                    status_name(status),
                    match status {
                        RuntimeHookStatus::WiringCurrent
                        | RuntimeHookStatus::WiringCurrentFailClosed => {
                            Style::new().fg(Color::Green)
                        }
                        RuntimeHookStatus::NotConfigured => Style::default(),
                        RuntimeHookStatus::NeedsReinstall
                        | RuntimeHookStatus::NeedsReinstallFailClosed => {
                            Style::new().fg(Color::Yellow)
                        }
                    },
                ),
                Err(_) => ("cannot inspect", Style::new().fg(Color::Red)),
            };
            let mut lines = vec![Line::from(vec![
                ratatui::text::Span::raw(format!("{:<15}", runtime.name)),
                ratatui::text::Span::styled(
                    match &runtime.managed {
                        Some(managed) => format!("managed · {}", managed.failure_policy.cli_name()),
                        None => status.to_owned(),
                    },
                    style,
                ),
            ])];
            // Keep the managed policy and a stale/unreadable wiring label
            // visible together even in the narrow side-by-side list pane.
            if runtime.managed.is_some() {
                let diagnostic = match effective_status {
                    Ok(
                        RuntimeHookStatus::NeedsReinstall
                        | RuntimeHookStatus::NeedsReinstallFailClosed,
                    ) => Some("reinstall required"),
                    Err(_) => Some("cannot inspect"),
                    _ => None,
                };
                if let Some(diagnostic) = diagnostic {
                    lines.push(Line::styled(format!("{:15}{diagnostic}", ""), style));
                }
            }
            ListItem::new(lines)
        })
        .collect::<Vec<_>>();
    let mut state =
        ListState::default().with_selected((!items.is_empty()).then_some(app.runtime_index));
    frame.render_stateful_widget(
        List::new(items)
            .block(list_pane_block(" Runtime integrations ", padding))
            .highlight_style(SELECTED_ROW_STYLE)
            .highlight_symbol("> "),
        list_area,
        &mut state,
    );
    let text = match app.selected_runtime() {
        Some(runtime) => {
            let mut lines = vec![
                Line::styled(runtime.name, Style::new().add_modifier(Modifier::BOLD)),
                Line::from(""),
            ];
            match runtime.effective_status() {
                Ok(status) => {
                    // Wiring the runtime skips, or that steps aside for a
                    // managed hook, never reads as current.
                    let ignored = runtime
                        .user_wiring_ignored
                        .as_ref()
                        .filter(|_| runtime.managed.is_none());
                    let wiring = match (status, ignored) {
                        (RuntimeHookStatus::NotConfigured, _) => "not configured",
                        (_, Some(_)) => "user wiring not effective",
                        (
                            RuntimeHookStatus::WiringCurrent
                            | RuntimeHookStatus::WiringCurrentFailClosed,
                            None,
                        ) => "wiring current",
                        (
                            RuntimeHookStatus::NeedsReinstall
                            | RuntimeHookStatus::NeedsReinstallFailClosed,
                            None,
                        ) => "reinstall required",
                    };
                    let current = status.failure_policy();
                    let target = match current {
                        FailurePolicy::Delegate => FailurePolicy::Block,
                        FailurePolicy::Block => FailurePolicy::Delegate,
                    };
                    let managed = if runtime.managed.is_some() {
                        "managed "
                    } else {
                        ""
                    };
                    lines.push(Line::from(format!("Status: {managed}{wiring}")));
                    if let Some(reason) = ignored {
                        lines.push(Line::from(format!("Why: {reason}")));
                    }
                    lines.push(Line::from(format!(
                        "Failure mode: {}{}",
                        current.cli_name(),
                        if matches!(status, RuntimeHookStatus::NotConfigured) {
                            " on install"
                        } else {
                            ""
                        }
                    )));
                    lines.push(Line::from(""));
                    lines.push(Line::from(format!(
                        "[f] {} {}",
                        if matches!(status, RuntimeHookStatus::NotConfigured) {
                            "Install with"
                        } else {
                            "Switch to"
                        },
                        target.cli_name()
                    )));
                    lines.push(Line::from(
                        if matches!(status, RuntimeHookStatus::NotConfigured) {
                            "[i] Install with fail-open"
                        } else {
                            "[i] Reinstall wiring"
                        },
                    ));
                    lines.push(Line::from("[u] Uninstall wiring"));
                }
                Err(error) => {
                    if let Some(managed) = &runtime.managed {
                        lines.push(Line::from(format!(
                            "Status: managed wiring cannot be inspected ({error})"
                        )));
                        lines.push(Line::from(format!(
                            "Failure mode: {}",
                            managed.failure_policy.cli_name()
                        )));
                    } else {
                        lines.push(Line::from(format!("Status: cannot inspect ({error})")));
                    }
                    lines.push(Line::from(""));
                    lines.push(Line::from("[i] Install or repair wiring"));
                    lines.push(Line::from("[u] Uninstall wiring"));
                }
            }
            if let Some(notice) = runtime.coverage_notice {
                lines.push(Line::from(""));
                lines.push(Line::from(notice));
            }
            if let Some(decision) = &runtime.last_managed_decision {
                lines.push(Line::from(""));
                lines.push(Line::from(decision.status_line()));
                lines.push(Line::from(LAST_MANAGED_DECISION_CAVEAT));
            }
            lines.extend([
                Line::from(""),
                Line::from("Restart or reload the runtime after wiring changes."),
                Line::from(""),
                Line::from(format!("Docs: nah docs {}", runtime.docs_topic)),
            ]);
            Text::from(lines)
        }
        None => Text::from("No supported runtimes."),
    };
    render_details_pane(
        frame,
        app,
        " Details ".to_owned(),
        text,
        detail_area,
        padding,
    );
}
