//! The full-screen operator UI: guards, runtime wiring, and the
//! decision log.

mod app;
mod view;

use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use app::{App, Screen};

/// How often an idle session re-checks the decision log for new decisions.
const TICK: Duration = Duration::from_millis(500);

pub(crate) fn run() -> Result<(), String> {
    let mut app = App::load()?;
    ratatui::run(|terminal| session(terminal, &mut app))
        .map_err(|error| format!("terminal interaction failed: {error}"))
}

fn session(terminal: &mut ratatui::DefaultTerminal, app: &mut App) -> std::io::Result<()> {
    loop {
        terminal.draw(|frame| view::render_tui(frame, app))?;
        if !event::poll(TICK)? {
            app.poll_log();
            app.poll_nap();
            continue;
        }
        let event = event::read()?;
        let Event::Key(key) = event else {
            continue;
        };
        if key.kind == KeyEventKind::Press {
            match handle_key(app, key) {
                Some(SessionAction::Quit) => return Ok(()),
                Some(SessionAction::ConfigureRuntime) => app.confirm(),
                None => {}
            }
        }
    }
}

/// Actions that need coordination with the full-screen session.
enum SessionAction {
    Quit,
    ConfigureRuntime,
}

fn handle_key(app: &mut App, key: KeyEvent) -> Option<SessionAction> {
    if app.help_open {
        if matches!(key.code, KeyCode::Char('?') | KeyCode::Esc) {
            app.help_open = false;
        }
        return None;
    }
    if app.summary_open {
        if matches!(key.code, KeyCode::Char('s') | KeyCode::Esc) {
            app.summary_open = false;
        }
        return None;
    }
    if app.presets_open {
        match key.code {
            KeyCode::Char('?') => app.help_open = true,
            KeyCode::Char('p') | KeyCode::Esc => app.close_presets(),
            KeyCode::Up | KeyCode::Char('k') => app.move_preset_selection(false),
            KeyCode::Down | KeyCode::Char('j') => app.move_preset_selection(true),
            KeyCode::PageUp => app.scroll_dialog(false, true),
            KeyCode::PageDown => app.scroll_dialog(true, true),
            KeyCode::Char(' ') | KeyCode::Enter => app.stage_selected_preset(),
            _ => {}
        }
        return None;
    }
    if app.confirmation.is_some() {
        if key.code == KeyCode::Char('?') {
            app.help_open = true;
            return None;
        }
        // The operator's commands scroll; they may not fit the terminal.
        if matches!(
            app.confirmation,
            Some(app::Confirmation::OperatorCommands { .. })
        ) {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => app.scroll_dialog(false, false),
                KeyCode::Down | KeyCode::Char('j') => app.scroll_dialog(true, false),
                KeyCode::PageUp => app.scroll_dialog(false, true),
                KeyCode::PageDown => app.scroll_dialog(true, true),
                _ => {}
            }
        }
        match key.code {
            KeyCode::Char('y')
                if matches!(
                    app.confirmation.as_ref(),
                    Some(app::Confirmation::DiscardChanges { .. })
                ) =>
            {
                return Some(SessionAction::Quit);
            }
            KeyCode::Char('y')
                if matches!(
                    app.confirmation.as_ref(),
                    Some(app::Confirmation::ConfigureRuntime { .. })
                ) =>
            {
                return Some(SessionAction::ConfigureRuntime);
            }
            KeyCode::Char('y') => app.confirm(),
            KeyCode::Char('n') | KeyCode::Esc => app.cancel_confirmation(),
            _ => {}
        }
        return None;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return app.request_quit().then_some(SessionAction::Quit);
    }
    // Typing a search query takes every printable key, so the single-key
    // bindings below stay dormant until Enter confirms or Esc abandons it.
    if app.log_search_editing {
        match key.code {
            KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                app.push_log_search(character);
            }
            KeyCode::Backspace => app.pop_log_search(),
            KeyCode::Enter => app.confirm_log_search(),
            KeyCode::Esc => app.cancel_log_search(),
            _ => {}
        }
        return None;
    }
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => {
            return app.request_quit().then_some(SessionAction::Quit);
        }
        KeyCode::Char(key) if key == Screen::Guards.key() => app.select_screen(Screen::Guards),
        KeyCode::Char(key) if key == Screen::Runtimes.key() => {
            app.select_screen(Screen::Runtimes);
        }
        KeyCode::Char(key) if key == Screen::Log.key() => app.select_screen(Screen::Log),
        KeyCode::Tab => app.next_screen(),
        KeyCode::BackTab => app.previous_screen(),
        KeyCode::Up | KeyCode::Char('k') => app.move_selection(false),
        KeyCode::Down | KeyCode::Char('j') => app.move_selection(true),
        KeyCode::Char('R') => app.refresh(),
        // The banner is on every screen, so its wake key is too.
        KeyCode::Char('w') => app.request_wake(),
        KeyCode::Char(' ') if is_guard_screen(app.screen) => app.toggle_guard(),
        KeyCode::Char('p') if is_guard_screen(app.screen) => app.open_presets(),
        KeyCode::Char('D') if is_guard_screen(app.screen) => app.reset_to_defaults(),
        KeyCode::Char('S') if is_guard_screen(app.screen) => app.stage_strict(),
        KeyCode::Char('d') if is_guard_screen(app.screen) => app.reset_guard(),
        KeyCode::Enter if is_guard_screen(app.screen) => app.apply_guards(),
        KeyCode::Right | KeyCode::Char('l') if is_guard_screen(app.screen) => app.open_selected(),
        KeyCode::Left | KeyCode::Char('h') if is_guard_screen(app.screen) => app.close_selected(),
        KeyCode::Char('i') if app.screen == Screen::Runtimes => app.request_runtime(true),
        KeyCode::Char('u') if app.screen == Screen::Runtimes => app.request_runtime(false),
        KeyCode::Char('f') if app.screen == Screen::Runtimes => {
            app.request_runtime_failure_policy();
        }
        KeyCode::Char('v') if app.screen == Screen::Log => app.cycle_log_filter(),
        KeyCode::Char('r') if app.screen == Screen::Log => app.cycle_log_runtime_filter(),
        KeyCode::Char('/') if app.screen == Screen::Log => app.begin_log_search(),
        KeyCode::Char('s') if app.screen == Screen::Log => app.open_summary(),
        KeyCode::PageUp => app.scroll_detail(false),
        KeyCode::PageDown => app.scroll_detail(true),
        KeyCode::Char('?') => app.help_open = true,
        _ => {}
    }
    None
}

/// Only the guard screen stages guard changes into the pending batch.
const fn is_guard_screen(screen: Screen) -> bool {
    matches!(screen, Screen::Guards)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::nap::NapMode;
    use crate::runtime::FailurePolicy;

    use app::{Confirmation, MessageKind, NapStatus};

    fn press(app: &mut App, code: KeyCode) -> Option<SessionAction> {
        handle_key(app, KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn applying_guards_stays_inside_the_session() {
        let mut app = App::fixture();

        assert!(press(&mut app, KeyCode::Enter).is_none());

        let message = app.message.as_ref().unwrap();
        assert_eq!(message.kind, MessageKind::Info);
        assert!(!message.text.is_empty());
        assert_eq!(app.pending_count(), 0);
        assert_eq!(app.screen, Screen::Guards);
        assert!(app.confirmation.is_none());
    }

    #[test]
    fn contextual_help_opens_and_closes_on_every_screen() {
        let mut app = App::fixture();
        for screen in [Screen::Guards, Screen::Runtimes, Screen::Log] {
            app.select_screen(screen);
            press(&mut app, KeyCode::Char('?'));
            assert!(app.help_open, "{screen:?}");

            // Help owns its keys until it closes.
            press(&mut app, KeyCode::Char('q'));
            assert!(app.help_open, "{screen:?}");
            assert_eq!(app.screen, screen);

            press(&mut app, KeyCode::Char('?'));
            assert!(!app.help_open, "{screen:?}");
            press(&mut app, KeyCode::Char('?'));
            press(&mut app, KeyCode::Esc);
            assert!(!app.help_open, "{screen:?}");
        }
    }

    #[test]
    fn help_preserves_the_confirmation_underneath_it() {
        let mut app = App::fixture();
        app.select_screen(Screen::Runtimes);
        press(&mut app, KeyCode::Char('i'));
        let confirmation = app.confirmation.clone();

        press(&mut app, KeyCode::Char('?'));
        assert!(app.help_open);
        press(&mut app, KeyCode::Esc);

        assert!(!app.help_open);
        assert_eq!(app.confirmation, confirmation);
    }

    #[test]
    fn wiring_a_runtime_stays_inside_the_session() {
        let mut app = App::fixture();
        app.select_screen(Screen::Runtimes);
        press(&mut app, KeyCode::Char('i'));

        let outcome = press(&mut app, KeyCode::Char('y'));

        assert!(matches!(outcome, Some(SessionAction::ConfigureRuntime)));
        // The session applies this action without leaving the alternate screen.
        assert!(matches!(
            app.confirmation,
            Some(Confirmation::ConfigureRuntime { install: true, .. })
        ));
    }

    #[test]
    fn changing_runtime_failure_mode_stays_inside_the_session() {
        let mut app = App::fixture();
        app.select_screen(Screen::Runtimes);
        press(&mut app, KeyCode::Char('f'));

        let outcome = press(&mut app, KeyCode::Char('y'));

        assert!(matches!(outcome, Some(SessionAction::ConfigureRuntime)));
        assert!(matches!(
            app.confirmation,
            Some(Confirmation::ConfigureRuntime {
                failure_policy: Some(FailurePolicy::Block),
                ..
            })
        ));
    }

    #[test]
    fn discarding_pending_changes_quits() {
        let mut app = App::fixture();
        press(&mut app, KeyCode::Char(' '));
        assert!(press(&mut app, KeyCode::Char('q')).is_none());
        assert!(matches!(
            app.confirmation,
            Some(Confirmation::DiscardChanges { count: 1 })
        ));

        assert!(matches!(
            press(&mut app, KeyCode::Char('y')),
            Some(SessionAction::Quit)
        ));
    }

    fn press_with(app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> Option<SessionAction> {
        handle_key(app, KeyEvent::new(code, modifiers))
    }

    /// Opens the search on the log screen the way a user does.
    fn searching_app() -> App {
        let mut app = App::fixture();
        app.select_screen(Screen::Log);
        press(&mut app, KeyCode::Char('/'));
        assert!(app.log_search_editing);
        app
    }

    #[test]
    fn typing_a_search_takes_the_keys_its_bindings_own() {
        let mut app = searching_app();

        // Every one of these runs a binding outside input mode.
        for code in [
            KeyCode::Char('q'),
            KeyCode::Char('v'),
            KeyCode::Char('j'),
            KeyCode::Char('k'),
            KeyCode::Char('5'),
            KeyCode::Tab,
        ] {
            assert!(press(&mut app, code).is_none(), "{code:?}");
        }

        assert_eq!(app.log_search, "qvjk5");
        assert_eq!(app.screen, Screen::Log);
        assert_eq!(app.log_filter, None);
        assert!(app.log_search_editing);

        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.log_search, "qvjk");

        press(&mut app, KeyCode::Enter);
        assert!(!app.log_search_editing);
        assert_eq!(app.log_search, "qvjk");
    }

    #[test]
    fn question_mark_is_search_text_while_editing() {
        let mut app = searching_app();

        press(&mut app, KeyCode::Char('?'));

        assert_eq!(app.log_search, "?");
        assert!(!app.help_open);
    }

    #[test]
    fn escape_leaves_search_input_with_the_query_cleared() {
        let mut app = searching_app();
        press(&mut app, KeyCode::Char('g'));

        assert!(press(&mut app, KeyCode::Esc).is_none());

        assert!(!app.log_search_editing);
        assert!(app.log_search.is_empty());
        // The next Esc is the quit key again.
        assert!(matches!(
            press(&mut app, KeyCode::Esc),
            Some(SessionAction::Quit)
        ));
    }

    #[test]
    fn control_c_quits_out_of_search_input() {
        let mut app = searching_app();
        press(&mut app, KeyCode::Char('g'));

        // Other control chords are not text and do nothing.
        assert!(press_with(&mut app, KeyCode::Char('v'), KeyModifiers::CONTROL).is_none());
        assert_eq!(app.log_search, "g");

        assert!(matches!(
            press_with(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL),
            Some(SessionAction::Quit)
        ));
    }

    #[test]
    fn s_shows_the_log_summary_and_s_or_escape_hides_it() {
        let mut app = App::fixture();
        // Elsewhere the key is not the summary's.
        press(&mut app, KeyCode::Char('s'));
        assert!(!app.summary_open);

        app.select_screen(Screen::Log);
        press(&mut app, KeyCode::Char('s'));
        assert!(app.summary_open);
        press(&mut app, KeyCode::Char('s'));
        assert!(!app.summary_open);

        press(&mut app, KeyCode::Char('s'));
        // Esc closes the summary rather than quitting.
        assert!(press(&mut app, KeyCode::Esc).is_none());
        assert!(!app.summary_open);
        assert_eq!(app.screen, Screen::Log);
    }

    #[test]
    fn r_filters_runtimes_only_on_the_log() {
        let mut app = App::fixture();
        app.select_screen(Screen::Log);

        press(&mut app, KeyCode::Char('r'));
        assert_eq!(app.log_runtime_filter.as_deref(), Some("claude"));

        // Elsewhere the key leaves the filter alone.
        app.select_screen(Screen::Guards);
        press(&mut app, KeyCode::Char('r'));
        assert_eq!(app.log_runtime_filter.as_deref(), Some("claude"));
    }

    /// The wake itself writes to the real nap state, so these drive the key up
    /// to the confirmation and cancel it, never past it.
    #[test]
    fn w_offers_to_end_a_nap_only_while_one_is_active() {
        let mut app = App::fixture();

        assert!(press(&mut app, KeyCode::Char('w')).is_none());
        assert!(app.confirmation.is_none());

        app.nap = Some(NapStatus {
            mode: NapMode::All,
            remaining: 120,
        });
        // Every screen answers the key, the log one included.
        for screen in [Screen::Guards, Screen::Log] {
            app.select_screen(screen);
            assert!(press(&mut app, KeyCode::Char('w')).is_none(), "{screen:?}");
            assert!(
                matches!(
                    app.confirmation,
                    Some(Confirmation::EndNap {
                        mode: NapMode::All,
                        ..
                    })
                ),
                "{screen:?}"
            );
            app.cancel_confirmation();
        }
    }

    #[test]
    fn backing_out_of_the_wake_confirmation_leaves_the_nap_alone() {
        for code in [KeyCode::Char('n'), KeyCode::Esc] {
            let mut app = App::fixture();
            let nap = Some(NapStatus {
                mode: NapMode::SelfProtection,
                remaining: 90,
            });
            app.nap = nap.clone();
            press(&mut app, KeyCode::Char('w'));
            assert!(app.confirmation.is_some(), "{code:?}");

            assert!(press(&mut app, code).is_none(), "{code:?}");

            assert!(app.confirmation.is_none(), "{code:?}");
            assert_eq!(app.nap, nap, "{code:?}");
        }
    }

    /// The operator's commands scroll with the arrow and page keys, which
    /// leave the dialog open; Esc closes it and keeps the staged batch.
    #[test]
    fn operator_commands_scroll_until_closed() {
        let mut app = App::fixture();
        app.operator_program = Some(Ok("/opt/nah/bin/nah".into()));
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Enter);
        assert!(matches!(
            app.confirmation,
            Some(Confirmation::OperatorCommands { .. })
        ));
        for code in [KeyCode::Down, KeyCode::Char('j'), KeyCode::PageDown] {
            assert!(press(&mut app, code).is_none(), "{code:?}");
        }
        assert!(app.dialog_scroll > 2);
        press(&mut app, KeyCode::Up);
        press(&mut app, KeyCode::PageUp);
        assert!(app.confirmation.is_some());
        press(&mut app, KeyCode::Esc);
        assert!(app.confirmation.is_none());
        assert_eq!(app.pending_count(), 1);
    }

    #[test]
    fn p_opens_presets_overlay_on_guards_and_stages_additively() {
        let mut app = App::fixture();
        app.select_screen(Screen::Runtimes);
        press(&mut app, KeyCode::Char('p'));
        assert!(!app.presets_open);

        app.select_screen(Screen::Guards);
        press(&mut app, KeyCode::Char('p'));
        assert!(app.presets_open);
        assert_eq!(app.preset_index, 0);

        // Stage the first preset, then move to the second and stage it too.
        press(&mut app, KeyCode::Char(' '));
        let first_count = app.pending_count();
        assert_eq!(
            first_count,
            crate::guard_presets::guard_presets()[0].rules.len()
        );
        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.preset_index, 1);
        press(&mut app, KeyCode::Enter);
        assert_eq!(
            app.pending_count(),
            first_count + crate::guard_presets::guard_presets()[1].rules.len()
        );

        press(&mut app, KeyCode::Esc);
        assert!(!app.presets_open);
    }

    #[test]
    fn cancelling_a_confirmation_keeps_the_batch() {
        for code in [KeyCode::Char('n'), KeyCode::Esc] {
            let mut app = App::fixture();
            press(&mut app, KeyCode::Char(' '));
            press(&mut app, KeyCode::Char('q'));

            assert!(press(&mut app, code).is_none(), "{code:?}");

            assert!(app.confirmation.is_none(), "{code:?}");
            assert_eq!(app.pending_count(), 1, "{code:?}");
        }
    }
}
