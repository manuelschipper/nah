use super::{SummaryForm, summary_lines};
use crate::tui::app::{App, Screen, SummaryRow};
use crate::tui::view::SUMMARY_GUARDS;
use crate::tui::view::tests::{rendered, row};

/// The log screen with its summary open over a log holding a call of every
/// kind: 40 delegated, 12 blocked by four guards, and 8 failed evaluation.
fn summary_app() -> App {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    app.summary_open = true;
    app.log_summary = crate::records::LogSummary {
        calls: 60,
        ran: 40,
        blocked: 12,
        blocking_guards: [
            ("secrets", 5),
            ("work", 4),
            ("untrusted-code", 2),
            ("machine", 1),
        ]
        .into_iter()
        .map(|(guard, count)| (guard.to_owned(), count))
        .collect(),
    };
    app.failure_summary = Some(crate::records::FailureSummary {
        calls: 8,
        let_run: 6,
        blocked: 1,
        latest_timestamp: "2026-07-23T12:00:05Z".into(),
        latest_component: "observation".into(),
    });
    app
}

/// The rendered rows of the summary, each with its count.
fn summary_rows(output: &str) -> Vec<(SummaryRow, usize)> {
    [
        SummaryRow::Ran,
        SummaryRow::Blocked,
        SummaryRow::NotFullyChecked,
    ]
    .into_iter()
    .filter_map(|wanted| {
        output.lines().find_map(|line| {
            let mut cells = line
                .split("  ")
                .map(|cell| cell.trim_matches([' ', '│']))
                .filter(|cell| !cell.is_empty());
            let count = cells.find_map(|cell| cell.parse::<usize>().ok())?;
            cells
                .next()?
                .starts_with(wanted.label())
                .then_some((wanted, count))
        })
    })
    .collect()
}

#[test]
fn the_log_summary_rows_add_up_to_every_call() {
    let app = summary_app();
    let output = rendered(&app, 80, 24);

    let rows = summary_rows(&output);
    assert_eq!(rows, app.summary_rows(), "{output}");
    assert_eq!(rows.len(), 3, "{output}");
    assert_eq!(
        rows.iter().map(|(_, count)| count).sum::<usize>(),
        app.log_summary.calls
    );
    // At 80 columns the blocked row names the three guards that blocked most.
    let blocked = row(&output, SummaryRow::Blocked.label());
    for guard in ["secrets 5", "work 4", "untrusted-code 2"] {
        assert!(blocked.contains(guard), "{output}");
    }
    assert!(!output.contains("machine 1"), "{output}");

    // The longest shipped guard names, with three-digit counts, still all
    // fit at 80 columns.
    let mut app = summary_app();
    app.log_summary.ran += 221;
    app.log_summary.calls += 221;
    app.log_summary.blocking_guards = [
        ("untrusted-code", 35),
        ("infrastructure", 25),
        ("exfiltration", 15),
        ("machine", 1),
    ]
    .into_iter()
    .map(|(guard, count)| (guard.to_owned(), count))
    .collect();
    let output = rendered(&app, 80, 24);
    for guard in ["untrusted-code 35", "infrastructure 25", "exfiltration 15"] {
        assert!(output.contains(guard), "{output}");
    }
    assert_eq!(summary_rows(&output), app.summary_rows(), "{output}");

    // A row with no calls is left out, and the rest still add up.
    let mut app = summary_app();
    app.log_summary.calls -= app.log_summary.ran;
    app.log_summary.ran = 0;
    let output = rendered(&app, 80, 24);
    let rows = summary_rows(&output);
    assert!(
        rows.iter().all(|(row, _)| *row != SummaryRow::Ran),
        "{output}"
    );
    assert_eq!(
        rows.iter().map(|(_, count)| count).sum::<usize>(),
        app.log_summary.calls
    );
}

#[test]
fn an_empty_or_unreadable_log_summarizes_no_rows() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    app.summary_open = true;
    let empty = rendered(&app, 80, 24);
    assert!(summary_rows(&empty).is_empty(), "{empty}");

    // A log that could not be read is not shown as an empty one.
    let mut app = summary_app();
    app.log_unreadable = Some("decision log is unreadable: audit-io".into());
    let unreadable = rendered(&app, 80, 24);
    assert!(summary_rows(&unreadable).is_empty(), "{unreadable}");
    let full = SummaryForm {
        guards: SUMMARY_GUARDS,
        guards_below: false,
        details: true,
    };
    assert_ne!(
        summary_lines(&app, full),
        summary_lines(&App::fixture(), full)
    );
}

#[test]
fn a_narrow_terminal_drops_the_guards_beside_the_blocked_count_first() {
    let app = summary_app();
    let output = rendered(&app, 50, 24);

    assert_eq!(summary_rows(&output), app.summary_rows(), "{output}");
    assert!(!output.contains("secrets 5"), "{output}");
    // Each row still fits on its own line.
    for (wanted, count) in app.summary_rows() {
        let label = format!("{count}  {}", wanted.label());
        assert_eq!(
            output.lines().filter(|line| line.contains(&label)).count(),
            1,
            "{output}"
        );
    }
}
