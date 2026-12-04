use ratatui::Frame;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph, Wrap};

use crate::tui::app::{App, Screen};

use super::Spacing;
use super::dialog_layout::dialog_area;

/// Contextual help explains the active screen and notes any confirmation it covers.
pub(super) fn render_contextual_help(frame: &mut Frame<'_>, app: &App, spacing: Spacing) {
    let text = help_lines(app);
    let (area, padding) = dialog_area(&text, 48, spacing, frame.area());
    frame.render_widget(Clear, area);
    frame.render_widget(
        Paragraph::new(text)
            .block(
                Block::default()
                    .title(format!(" Help \u{2014} {} ", help_title(app.screen)))
                    .borders(Borders::ALL)
                    .padding(Padding::horizontal(padding))
                    .border_style(Style::new().fg(Color::Cyan)),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
}

/// The contextual help lines put screen keys before the global keys.
pub(super) fn help_lines(app: &App) -> Vec<Line<'static>> {
    let mut lines = vec![help_heading("ABOUT")];
    lines.extend(match app.screen {
        Screen::Guards => vec![
            Line::from("Rules block understood danger; they never approve a call."),
            Line::from("Each rule is on or off, with a default; a guard groups rules."),
            Line::from("[x] on  [ ] off  [z] napping"),
            Line::from(format!(
                "Pause one for 10 minutes: run `{}` in another terminal.",
                app.operator_command(&["nap", "NAME"])
            )),
            Line::from(""),
            help_heading("KEYS"),
            Line::from("Space toggle a rule. On a guard, turn all on if any are off."),
            Line::from("Space on an all-on guard turns all its rules off."),
            Line::from("\u{2190}/\u{2192} or h/l fold a guard's rules"),
            Line::from("d the selected rule or guard back to its defaults"),
            Line::from("D every rule to its default  S every rule on (strict)"),
            Line::from("Enter apply pending changes"),
        ],
        Screen::Runtimes => vec![
            Line::from("Runtime wiring lets nah inspect supported tool calls before execution."),
            Line::from("Fail-open (default): unfinished evaluations delegate, except some blocks."),
            Line::from("Fail-closed: every unfinished evaluation blocks."),
            Line::from("`nah docs configuration` lists the blocks either mode keeps."),
            Line::from("Ordinary unknown or uncertain calls delegate in either mode."),
            Line::from("nah never approves a call; delegation returns control to the runtime."),
            Line::from(""),
            help_heading("KEYS"),
            Line::from("f change failure mode"),
            Line::from("i install/reinstall  u uninstall"),
        ],
        Screen::Log => vec![
            Line::from("Block means a rule, self-protection, or failure policy stopped the call."),
            Line::from("Delegate means nah did not block; the runtime keeps control."),
            Line::from("Delegate is not approval."),
            Line::from("Unavailable means no valid decision was produced."),
            Line::from("The log stores redacted decision details."),
            Line::from(""),
            help_heading("KEYS"),
            Line::from("/ search  v outcome filter  r runtime filter"),
            Line::from("s summary of every call the log holds"),
        ],
    });
    if app.confirmation.is_some() {
        lines.extend([
            Line::from(""),
            help_heading("OPEN PROMPT"),
            Line::from("Close help, then y confirms; n or Esc cancels."),
        ]);
    }
    lines.extend([
        Line::from(""),
        help_heading("GLOBAL"),
        Line::from("1-3 open tab  Tab/Shift-Tab cycle tabs"),
        Line::from("Up/Down or j/k move  PgUp/PgDn scroll details"),
        Line::from("R refresh  q quit"),
    ]);
    if app.nap.is_some() {
        lines.push(Line::from("w end the active nap"));
    }
    lines.push(Line::from("? or Esc close help"));
    lines
}

fn help_heading(text: &'static str) -> Line<'static> {
    Line::styled(
        text,
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    )
}

/// The screen name shared by full help and its too-small notice.
pub(super) const fn help_title(screen: Screen) -> &'static str {
    match screen {
        Screen::Guards => "Guards",
        Screen::Runtimes => "Runtime integrations",
        Screen::Log => "Decision log",
    }
}
