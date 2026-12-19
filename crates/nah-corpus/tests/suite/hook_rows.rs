//! Hook rows run through Nah's real hook, each in a repository of its own.

use std::collections::BTreeSet;

use nah_corpus::{corpus_dir, in_parallel, load_cases, load_hook_cases, run_hook_case};
use nah_corpus_schema::{HookCall, HookCase, HookRuntime};

/// The runtimes every hook row runs in, covering known and unknown shells.
const EVERY_ROW: [HookRuntime; 3] = [HookRuntime::Claude, HookRuntime::Codex, HookRuntime::Hermes];

/// Extra runtimes that decide shell calls as Codex (an unknown shell) or
/// Hermes (bash) does.
const SAMPLED: [HookRuntime; 3] = [HookRuntime::Grok, HookRuntime::Opencode, HookRuntime::Pi];
const SAMPLE: usize = 8;

#[test]
fn every_hook_row_answers_as_expected() {
    let dir = corpus_dir();
    let cases = load_hook_cases(&dir).unwrap_or_else(|errors| panic!("{}", errors.join("\n")));
    assert!(!cases.is_empty(), "no hook rows in {}", dir.display());
    let frozen = load_cases(&dir)
        .expect("load corpus")
        .into_iter()
        .map(|case| case.id)
        .collect::<BTreeSet<_>>();
    let nah = std::path::Path::new(env!("CARGO_BIN_EXE_nah-corpus-hook"));
    let check = |(index, case): (usize, &HookCase)| -> Vec<String> {
        if frozen.contains(&case.id) {
            return vec![format!("{}: a frozen row has the same id", case.id)];
        }
        // A tool call names one runtime's own tool, so only that runtime
        // decides it.
        let others = EVERY_ROW
            .into_iter()
            .chain(
                SAMPLED
                    .into_iter()
                    .enumerate()
                    .filter(|(offset, _)| index % SAMPLE == offset * SAMPLE / SAMPLED.len())
                    .map(|(_, runtime)| runtime),
            )
            .filter(|runtime| *runtime != case.runtime && matches!(case.call, HookCall::Command(_)))
            .collect::<Vec<_>>();
        let answers = match run_hook_case(case, nah, &others) {
            Ok(answers) => answers,
            Err(error) => return vec![format!("{}: {error}", case.id)],
        };
        let answered = |runtime: HookRuntime| {
            let at = std::iter::once(case.runtime)
                .chain(others.iter().copied())
                .position(|other| other == runtime)
                .expect("a runtime the row ran in");
            &answers[at]
        };
        let mut failures = Vec::new();
        for runtime in std::iter::once(case.runtime).chain(others.iter().copied()) {
            let answer = answered(runtime);
            if answer.denial.is_none() && !answer.evaluated {
                failures.push(format!(
                    "{}: {} let the call go on without an evaluated decision",
                    case.id,
                    runtime.as_str()
                ));
            }
        }
        for runtime in SAMPLED
            .into_iter()
            .filter(|runtime| others.contains(runtime))
        {
            let (sampled, codex) = (answered(runtime), answered(HookRuntime::Codex));
            if sampled.denial.is_some() != codex.denial.is_some()
                || sampled.evaluated != codex.evaluated
            {
                failures.push(format!(
                    "{}: {} decides it unlike Codex: {sampled:?} against {codex:?}",
                    case.id,
                    runtime.as_str(),
                ));
            }
        }
        failures
    };
    let cases = cases.iter().enumerate().collect::<Vec<_>>();
    let failures = in_parallel(&cases, |case| check(*case)).concat();
    assert!(
        failures.is_empty(),
        "hook rows that failed:\n{}",
        failures.join("\n")
    );
}
