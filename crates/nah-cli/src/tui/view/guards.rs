use nah_proto::ctx::Guard;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{List, ListItem, ListState};

use crate::commands::{GuardEntry, GuardTarget, default_name};
use crate::guard_knowledge::{guard_record, knowledge_for_rule};
use crate::tui::app::{App, NapStatus, RuleReason};

use super::panes::{SELECTED_ROW_STYLE, list_pane_block, render_details_pane};

/// The Guards screen shows staged switches and marks rules paused by a nap.
pub(super) fn render_guards(
    frame: &mut Frame<'_>,
    app: &App,
    list_area: Rect,
    detail_area: Rect,
    padding: u16,
) {
    let rows = app.guard_rows();
    // The row a list item may fill: the pane less its borders, the
    // selection marker and its padding.
    let width = usize::from(list_area.width.saturating_sub(4 + padding));
    let items = rows
        .iter()
        .map(|row| guard_item(app, row, width))
        .collect::<Vec<_>>();
    let visible = usize::from(list_area.height.saturating_sub(2));
    let mut state = ListState::default()
        .with_selected(Some(app.guard_index))
        .with_offset(list_offset(app, &rows, visible));
    frame.render_stateful_widget(
        List::new(items)
            .block(list_pane_block(" Guards ", padding))
            .highlight_style(SELECTED_ROW_STYLE)
            .highlight_symbol("> "),
        list_area,
        &mut state,
    );

    let (title, text) = match rows.get(app.guard_index) {
        Some(entry) => guard_details(app, entry),
        None => (" Details ".to_owned(), Text::from("No guards discovered.")),
    };
    render_details_pane(frame, app, title, text, detail_area, padding);
}

/// The first row to show. The selected row stays in view; when it heads an
/// open guard, so do as many of that guard's rows as fit, so a guard is read
/// together with its rules.
fn list_offset(app: &App, rows: &[&GuardEntry], visible: usize) -> usize {
    let selected = app.guard_index;
    let children = match rows.get(selected) {
        Some(row) if app.heading_open(row) == Some(true) => rows[selected + 1..]
            .iter()
            .take_while(|row| app.heading_open(row).is_none() && !is_guard(row))
            .count(),
        _ => 0,
    };
    (selected + children + 1)
        .saturating_sub(visible)
        .min(selected)
}

fn is_guard(row: &GuardEntry) -> bool {
    matches!(row.target, GuardTarget::Guard { .. })
}

/// A guard heads its rules with how many are on; a rule shows whether it
/// runs. `+` and `-` mark a heading whose rows are hidden or shown, `*`
/// marks a staged change, and the right edge says why a rule is not at its
/// default.
fn guard_item(app: &App, entry: &GuardEntry, width: usize) -> ListItem<'static> {
    let heading = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);
    let pending = Style::new().fg(Color::Yellow);
    let dim = Style::new().add_modifier(Modifier::DIM);
    let fold = Span::styled(
        match app.heading_open(entry) {
            Some(true) => "- ",
            Some(false) => "+ ",
            None => "  ",
        },
        dim,
    );
    let staged = if app.is_pending(entry) { "*" } else { " " };
    let napping = app.napping(&entry.target);
    let line = match &entry.target {
        GuardTarget::Guard { guard } => {
            let setting = if guard.configurable() {
                let (on, total) = app.rules_on(*guard);
                format!("{on}/{total} on")
            } else {
                "no switch".to_owned()
            };
            let mut spans = vec![
                fold,
                Span::styled(
                    format!("{:<16}", guard.name().to_ascii_uppercase()),
                    heading,
                ),
                Span::styled(
                    format!("{:<10}", format!("{setting}{staged}")),
                    if app.is_pending(entry) {
                        pending
                    } else {
                        Style::default()
                    },
                ),
            ];
            // An open guard's rows say this themselves.
            if app.heading_open(entry) != Some(true) {
                spans.extend(guard_summary(app, *guard));
            }
            Line::from(spans)
        }
        GuardTarget::Rule { rule } => {
            let name = rule.split_once('/').map_or(rule.as_str(), |(_, name)| name);
            let marker = if napping {
                Span::styled(format!("{NAPPING}{staged}"), pending)
            } else {
                Span::styled(
                    format!("{}{staged}", marker(app.rule_on(rule))),
                    if app.is_pending(entry) {
                        pending
                    } else {
                        Style::default()
                    },
                )
            };
            let tag = app.rule_reason(rule).map(|reason| match reason {
                RuleReason::Napping => Span::styled(nap_tag(app), pending),
                RuleReason::SetOn => Span::raw("set on"),
                RuleReason::SetOff => Span::raw("set off"),
            });
            tagged(
                vec![Span::raw("  "), marker, Span::raw(name.to_owned())],
                tag,
                width,
            )
        }
    };
    ListItem::new(line)
}

/// The marker of a rule that a nap pauses.
const NAPPING: &str = "[z]";

/// The marker of a rule that is on or off.
const fn marker(on: bool) -> &'static str {
    if on { "[x]" } else { "[ ]" }
}

/// `left`, then `tag` at the right edge of a row `width` columns wide.
fn tagged(mut left: Vec<Span<'static>>, tag: Option<Span<'static>>, width: usize) -> Line<'static> {
    if let Some(tag) = tag {
        let used = left.iter().map(Span::width).sum::<usize>() + tag.width();
        left.push(Span::raw(" ".repeat(width.saturating_sub(used).max(1))));
        left.push(tag);
    }
    Line::from(left)
}

fn nap_tag(app: &App) -> String {
    app.nap
        .as_ref()
        .map_or_else(String::new, |nap| format!("nap {}", nap.countdown_short()))
}

/// How many of `guard`'s rules each reason holds, in the order shown.
fn reason_counts(app: &App, guard: Guard) -> Vec<(RuleReason, usize)> {
    [RuleReason::SetOn, RuleReason::SetOff, RuleReason::Napping]
        .into_iter()
        .map(|reason| {
            let count = app
                .rules_of(guard)
                .filter(|rule| app.rule_reason(rule) == Some(reason))
                .count();
            (reason, count)
        })
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// What a folded guard says about its rules away from their defaults, so a
/// switched rule or a nap is never out of sight.
fn guard_summary(app: &App, guard: Guard) -> Option<Span<'static>> {
    let nap = Style::new().fg(Color::Yellow);
    let rules = app.rules_of(guard).count();
    let counts = reason_counts(app, guard);
    let napping = app.napping(&GuardTarget::Guard { guard })
        || (rules > 0 && counts == [(RuleReason::Napping, rules)]);
    if napping {
        return Some(Span::styled(nap_tag(app), nap));
    }
    let text = match counts.as_slice() {
        [] => return None,
        [(reason, count)] => format!(
            "{count} {}",
            match reason {
                RuleReason::SetOn => "set on",
                RuleReason::SetOff => "set off",
                RuleReason::Napping => "napping",
            }
        ),
        several => several
            .iter()
            .map(|(reason, count)| {
                format!(
                    "{count} {}",
                    match reason {
                        RuleReason::SetOn => "on",
                        RuleReason::SetOff => "off",
                        RuleReason::Napping => "nap",
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(", "),
    };
    let has_nap = counts
        .iter()
        .any(|(reason, _)| *reason == RuleReason::Napping);
    Some(Span::styled(
        text,
        if has_nap {
            nap
        } else {
            Style::new().add_modifier(Modifier::DIM)
        },
    ))
}

/// A reason in words, for the details pane and the message row.
fn reason_words(app: &App, reason: RuleReason) -> String {
    match reason {
        RuleReason::Napping => format!(
            "napping for {}",
            app.nap
                .as_ref()
                .map_or_else(String::new, NapStatus::countdown)
        ),
        RuleReason::SetOn => "set on by you".to_owned(),
        RuleReason::SetOff => "set off by you".to_owned(),
    }
}

/// The marker and the words for whether `rule` runs and why.
fn rule_status(app: &App, rule: &str) -> (&'static str, String) {
    let reason = app.rule_reason(rule);
    let marker = if reason == Some(RuleReason::Napping) {
        NAPPING
    } else {
        marker(app.rule_on(rule))
    };
    let words = reason.map_or_else(
        || {
            format!(
                "{} by default",
                if app.rule_on(rule) { "on" } else { "off" }
            )
        },
        |reason| reason_words(app, reason),
    );
    (marker, words)
}

/// Points at the fuller text a details pane has no room for.
fn more(command: &str) -> Line<'static> {
    Line::styled(
        format!("More: {command}"),
        Style::new().add_modifier(Modifier::DIM),
    )
}

/// The details pane's title and text for one guard or rule.
fn guard_details(app: &App, entry: &GuardEntry) -> (String, Text<'static>) {
    let bold = Style::new().add_modifier(Modifier::BOLD);
    let mut title = format!(" {} ", entry.target.name());
    let mut lines = Vec::new();
    match &entry.target {
        GuardTarget::Guard { guard } => {
            let record = guard_record(*guard);
            lines.push(Line::from(record.protects.trim().to_owned()));
            title = if guard.configurable() {
                let (on, total) = app.rules_on(*guard);
                format!(" {}: {on} of {total} rules on ", guard.name())
            } else {
                format!(" {}: no permanent switch ", guard.name())
            };
            let rules = app.rules_of(*guard).collect::<Vec<_>>();
            if !rules.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::styled("RULES", bold));
                let name = |rule: &str| {
                    rule.split_once('/')
                        .map_or(rule, |(_, name)| name)
                        .to_owned()
                };
                let width = rules
                    .iter()
                    .map(|rule| name(rule).len())
                    .max()
                    .unwrap_or_default();
                for rule in rules {
                    let (marker, words) = rule_status(app, rule);
                    lines.push(Line::from(format!(
                        "{marker} {:<width$}  {words}",
                        name(rule)
                    )));
                }
            }
            lines.push(Line::from(""));
            lines.push(more(&format!("nah docs guards {}", guard.name())));
        }
        GuardTarget::Rule { rule } => {
            let (marker, words) = rule_status(app, rule);
            lines.push(Line::styled(format!("{marker} {words}"), bold));
            if app.rule_reason(rule) == Some(RuleReason::Napping) {
                lines.push(Line::from("A nap pauses it; w ends the nap."));
            }
            if app.rule_reason(rule).is_some() {
                lines.push(Line::from(format!("Default: {}", default_name(rule))));
            }
        }
    }
    if let Some(behavior) = &entry.behavior {
        lines.push(Line::from(""));
        lines.push(Line::from(behavior.clone()));
    }
    if !entry.examples.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from("Examples:"));
        lines.extend(
            entry
                .examples
                .iter()
                .map(|example| Line::from(format!("- {example}"))),
        );
    }
    if let GuardTarget::Rule { rule } = &entry.target {
        lines.push(Line::from(""));
        lines.push(more(&format!("nah docs guards {rule}")));
    }
    (title, Text::from(lines))
}

/// The keys that act on the selected guards row.
pub(super) fn guard_keys(app: &App) -> &'static str {
    match app.selected_guard().map(|entry| &entry.target) {
        Some(GuardTarget::Guard { guard }) if guard.configurable() => {
            "Space on/off  \u{2190}/\u{2192} fold  d defaults"
        }
        Some(GuardTarget::Rule { .. }) => "Space on/off  d default  \u{2190} fold",
        Some(GuardTarget::Guard { .. }) | None => "\u{2190}/\u{2192} fold  D defaults  S strict",
    }
}

/// What the selected guards row is doing, and what Space would do to it.
pub(super) fn guard_hint(app: &App) -> String {
    let Some(entry) = app.selected_guard() else {
        return String::new();
    };
    match &entry.target {
        GuardTarget::Guard { guard } => {
            let rules = app.rules_of(*guard).collect::<Vec<_>>();
            if rules.is_empty() {
                return "No permanent switch. Protects nah's own files, hooks and settings."
                    .to_owned();
            }
            let on = rules
                .iter()
                .filter(|rule| {
                    app.rule_on(rule) && app.rule_reason(rule) != Some(RuleReason::Napping)
                })
                .count();
            let mut hint = format!(
                "{on} of {} rules on.  Space: turn all {}",
                rules.len(),
                if app.guard_all_on(*guard) {
                    "off"
                } else {
                    "on"
                }
            );
            let reasons = reason_counts(app, *guard)
                .into_iter()
                .map(|(reason, count)| format!("{count} {}", reason_words(app, reason)))
                .collect::<Vec<_>>();
            if !reasons.is_empty() {
                hint.push_str(&format!(": {}", reasons.join(", ")));
            }
            hint
        }
        GuardTarget::Rule { rule } => {
            let nap_only = if knowledge_for_rule(rule).nap_only {
                "  For a one-off exception, ask the operator for a nap."
            } else {
                ""
            };
            let space = if app.rule_on(rule) {
                "Space: turn off."
            } else {
                "Space: turn on."
            };
            let default = default_name(rule);
            match app.rule_reason(rule) {
                Some(RuleReason::Napping) => {
                    "Napping: it blocks nothing until the nap ends. w ends it now".to_owned()
                }
                Some(RuleReason::SetOn) => {
                    format!("Set on.  {space}  d: back to {default}")
                }
                Some(RuleReason::SetOff) => format!("Set off.  {space}  d: back to {default}"),
                None => format!("{} by default.  {space}{nap_only}", capitalized(default)),
            }
        }
    }
}

/// `word` with its first letter capitalized.
fn capitalized(word: &str) -> String {
    let mut characters = word.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    })
}
