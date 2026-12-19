//! Reconciles corpus expectations through the real decision seam; it does not reimplement policy.

use std::collections::{BTreeMap, BTreeSet};

use nah_cli::{DecisionResult, decide_replay_code, decide_replay_with_protection};
use nah_proto::action::Coverage;
use nah_proto::ctx::{AbsolutePath, Ctx, GuardSettings, Platform, SchemaVersion};
use nah_proto::decision::{DecisionCore, Verdict};
use nah_proto::effects::{Certainty, GapCategory, GuardEvidence, RelationKind};
use nah_proto::effinterp_proto::{CREATED_LINK_ALTERNATIVES_LIMIT, CommandShell};
use nah_proto::tool::ToolCallInput;

use crate::fixtures::FixtureRegistry;
use crate::production_stack::on_production_decision_stack;
use nah_corpus_schema::{CaseInput, CorpusCase, Expectation, ExpectedCoverage, ExpectedVerdict};

/// Corpus rows sorted by how their engine decision met the expectation and the
/// `corpus/TRIAGE.md` Expected-fail list.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Reconciliation {
    pub executed_green: Vec<String>,
    pub expected_failures: Vec<String>,
    pub unexpected_failures: Vec<String>,
    pub unexpected_passes: Vec<String>,
    pub ledger_errors: Vec<String>,
    /// Rows whose replay exhausted the analysis budget. A timed-out analysis is
    /// never a corpus decision, expected failure or not.
    pub analysis_limits: Vec<String>,
    /// Every guard some row's engine decision attributed, whatever the row
    /// expected.
    pub exercised_guards: BTreeSet<String>,
    /// Per decided row id, the guards its engine decision attributed.
    pub firing_guards: BTreeMap<String, BTreeSet<String>>,
    /// Decided row ids whose engine decision reported partial coverage.
    pub partial_coverage: BTreeSet<String>,
}

/// Decides every case through the production engine path and reconciles it
/// against the Expected-fail section of `ledger`, the text of `corpus/TRIAGE.md`.
pub fn reconcile_triage_ledger(
    cases: &[CorpusCase],
    fixtures: &FixtureRegistry,
    ledger: &str,
) -> Reconciliation {
    let (expected_fail, mut ledger_errors) = expected_fail_ids(ledger);
    let case_ids = cases
        .iter()
        .map(|case| case.id.as_str())
        .collect::<BTreeSet<_>>();
    for id in expected_fail.difference(&case_ids) {
        ledger_errors.push(format!("stale expected-fail `{id}`"));
    }

    let mut result = Reconciliation {
        ledger_errors,
        ..Reconciliation::default()
    };
    for case in cases {
        let outcome = inspect_case_decision(case, fixtures, None, CommandShell::Bash, |decision| {
            let firing = decision
                .core()
                .policy_attributions()
                .iter()
                .map(|guard| guard.name().to_owned())
                .collect::<BTreeSet<_>>();
            result.exercised_guards.extend(firing.iter().cloned());
            result.firing_guards.insert(case.id.clone(), firing);
            if decision.core().coverage() == Coverage::Partial {
                result.partial_coverage.insert(case.id.clone());
            }
            expectation_matches(&case.expected, decision)
        });
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(DecisionFailure::AnalysisLimit(code)) => {
                result.analysis_limits.push(format!(
                    "{}: replay hit the analysis budget ({code})",
                    case.id
                ));
                continue;
            }
            Err(DecisionFailure::Other(error)) => Err(error),
        };
        match (expected_fail.contains(case.id.as_str()), outcome) {
            (false, Ok(())) => result.executed_green.push(case.id.clone()),
            (true, Err(_)) => result.expected_failures.push(case.id.clone()),
            (false, Err(error)) => result
                .unexpected_failures
                .push(format!("{}: {error}", case.id)),
            (true, Ok(())) => result.unexpected_passes.push(case.id.clone()),
        }
    }
    result
}

pub(crate) enum DecisionFailure {
    AnalysisLimit(String),
    Other(String),
}

impl From<String> for DecisionFailure {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

impl DecisionFailure {
    fn into_message(self) -> String {
        match self {
            Self::AnalysisLimit(code) | Self::Other(code) => code,
        }
    }
}

/// The verdict, coverage, and gap codes of one replay. Corpus expectations
/// accept a full plan where a partial plan was named, so a row that must stay
/// partial for a specific gap checks this shape instead.
#[derive(Debug)]
pub struct DecisionShape {
    pub blocks: bool,
    pub coverage_partial: bool,
    pub gaps: Vec<(String, String)>,
}

pub fn decision_shape(
    case: &CorpusCase,
    fixtures: &FixtureRegistry,
) -> Result<DecisionShape, String> {
    inspect_case_decision(case, fixtures, None, CommandShell::Bash, |decision| {
        let evidence = decision
            .guard_evidence()
            .ok_or_else(|| "decided without guard evidence".to_owned())?
            .map_err(|error| format!("guard evidence invalid: {error:?}"))?;
        Ok(DecisionShape {
            blocks: decision.core().verdict() == Verdict::Block,
            coverage_partial: decision.core().coverage() == Coverage::Partial,
            gaps: evidence
                .graph()
                .gaps
                .iter()
                .map(|gap| (format!("{:?}", gap.category), gap.code.clone()))
                .collect(),
        })
    })
    .map_err(DecisionFailure::into_message)?
}

/// The verdict and diagnostics a shell replay returns after dropping its plan
/// and guard evidence on the decision stack.
#[derive(Debug)]
pub struct ShellDecision {
    pub core: DecisionCore,
    /// Positions in `ShippedGuards::definitions`, independent of rule settings.
    pub matched_parts: Vec<usize>,
    pub gap_codes: BTreeSet<String>,
}

/// Replays a row with its fixture's settings and the runtime's command shell.
pub fn decide_case_in_shell(
    case: &CorpusCase,
    fixtures: &FixtureRegistry,
    shell: CommandShell,
) -> Result<ShellDecision, String> {
    inspect_case_decision(case, fixtures, None, shell, |decision| ShellDecision {
        core: decision.core().clone(),
        matched_parts: decision.matched_parts().to_vec(),
        gap_codes: decision
            .guard_evidence()
            .and_then(Result::ok)
            .map(|evidence| {
                evidence
                    .graph()
                    .gaps
                    .iter()
                    .map(|gap| gap.code.clone())
                    .collect()
            })
            .unwrap_or_default(),
    })
    .map_err(DecisionFailure::into_message)
}

/// What one row's call matched, to compare guard settings without replaying
/// the row under each of them.
#[derive(Debug)]
pub struct RowMatches {
    pub id: String,
    /// The shipped rule parts the call matched, by position among
    /// `ShippedGuards::definitions`; matching never depends on settings.
    pub parts: Vec<usize>,
    /// Whether the row blocks with every guard off, as self-protection, the
    /// nesting limit or a paused posture decide whatever the settings.
    pub blocks_without_rules: bool,
}

/// Replays every case once with every rule enabled, and a blocked one again
/// with every guard off, under its own fixture otherwise. A row whose replay
/// fails is returned as an error instead.
pub fn row_matches(
    cases: &[CorpusCase],
    fixtures: &FixtureRegistry,
) -> (Vec<RowMatches>, Vec<String>) {
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    for case in cases {
        let row = inspect_case_decision(
            case,
            fixtures,
            Some(nah_cli::all_rules_enabled()),
            CommandShell::Bash,
            |decision| (decision.core().verdict(), decision.matched_parts().to_vec()),
        )
        .and_then(|(verdict, parts)| {
            let blocks_without_rules = verdict == Verdict::Block
                && inspect_case_decision(
                    case,
                    fixtures,
                    Some(nah_cli::all_rules_disabled()),
                    CommandShell::Bash,
                    |decision| decision.core().verdict(),
                )? == Verdict::Block;
            Ok(RowMatches {
                id: case.id.clone(),
                parts,
                blocks_without_rules,
            })
        });
        match row {
            Ok(row) => rows.push(row),
            Err(error) => errors.push(format!("{}: {}", case.id, error.into_message())),
        }
    }
    (rows, errors)
}

/// Replays, inspects and drops each in-process corpus decision on the
/// production decision stack. `inspect` returns only the facts its caller needs.
fn inspect_case_decision<R: Send>(
    case: &CorpusCase,
    fixtures: &FixtureRegistry,
    settings: Option<GuardSettings>,
    shell: CommandShell,
    inspect: impl FnOnce(&DecisionResult) -> R + Send,
) -> Result<R, DecisionFailure> {
    on_production_decision_stack(|| {
        replay_case_under(case, fixtures, settings, shell).map(|decision| inspect(&decision))
    })
}

/// Replays through the production engine with fixture answers for source,
/// path and host observations and the fixture budget in place of the live deadline.
fn replay_case_under(
    case: &CorpusCase,
    fixtures: &FixtureRegistry,
    settings: Option<GuardSettings>,
    shell: CommandShell,
) -> Result<DecisionResult, DecisionFailure> {
    let ctx_fixture = fixtures
        .ctx_fixtures
        .get(&case.ctx_fixture)
        .ok_or_else(|| format!("unknown context fixture `{}`", case.ctx_fixture))?;
    let observation_fixture = fixtures
        .observation_fixtures
        .get(&case.observation_fixture)
        .ok_or_else(|| format!("unknown observation fixture `{}`", case.observation_fixture))?;
    if observation_fixture.platform() != ctx_fixture.platform() {
        return Err("context and observation fixture platforms differ"
            .to_owned()
            .into());
    }
    let ctx = ctx_fixture.context()?;
    let ctx = match settings {
        Some(settings) => Ctx::new(ctx.platform(), ctx.home().clone(), settings)
            .map_err(|error| error.to_string())?,
        None => ctx,
    };
    let sources = observation_fixture.sources(ctx.home())?;
    let observe = |request: &_| observation_fixture.observation(request);
    // Code rows take the code hook's route; command and tool rows arrive as
    // one tool call.
    let result = match &case.input {
        CaseInput::Code { language, source } => {
            AbsolutePath::new(ctx.platform(), &observation_fixture.cwd)
                .map_err(|error| error.to_string())?;
            decide_replay_code(
                language.as_str(),
                source,
                &observation_fixture.cwd,
                &ctx,
                &ctx_fixture.self_protection()?,
                ctx_fixture.enforcement(),
                &sources,
                observation_fixture.observations(),
                observe,
            )?
        }
        CaseInput::Command(_) | CaseInput::Tool { .. } => decide_replay_with_protection(
            &tool_input(case, ctx.platform(), &observation_fixture.cwd)?
                .with_project_dirs(observation_fixture.project_dirs.clone())
                .with_shell(shell),
            &ctx,
            &ctx_fixture.self_protection()?,
            ctx_fixture.enforcement(),
            &sources,
            observation_fixture.observations(),
            observe,
        ),
    };
    // A typed refusal that blocks is the limit doing its job, and the row's
    // expectation names it. Other limits are checked against the replay evidence.
    if result.blocking_refusal().is_none()
        && let Some(code) = disqualifying_analysis_limit(&result)
    {
        return Err(DecisionFailure::AnalysisLimit(code.to_owned()));
    }
    require_healthy(result)
}

/// The gap code of a limit that prevents the replay from qualifying.
fn disqualifying_analysis_limit(result: &DecisionResult) -> Option<&str> {
    let evidence = result.guard_evidence()?.ok()?;
    evidence
        .graph()
        .gaps
        .iter()
        .filter(|gap| gap.category == GapCategory::Limit)
        .find(|gap| {
            let limit = evidence
                .coverage_attribution()
                .and_then(|attribution| attribution.boundaries.get(gap.id.0 as usize))
                .and_then(|boundary| boundary.limit.as_deref());
            // The created link target bound leaves a conservative effect for
            // policy to judge, including when the guard that reads it is off.
            limit != Some(CREATED_LINK_ALTERNATIVES_LIMIT)
        })
        .map(|gap| gap.code.as_str())
}

fn require_healthy(result: DecisionResult) -> Result<DecisionResult, DecisionFailure> {
    if let Some(failure) = result.failures().first() {
        Err(format!(
            "evaluation failed: {}/{}/{}",
            failure.source(),
            failure.component(),
            failure.code()
        )
        .into())
    } else {
        Ok(result)
    }
}

pub(crate) fn tool_input(
    case: &CorpusCase,
    platform: Platform,
    cwd: &str,
) -> Result<ToolCallInput, String> {
    let (tool, mut input) = match &case.input {
        CaseInput::Command(command) => ("Bash", serde_json::json!({"command": command})),
        CaseInput::Tool { tool, input } => (tool.as_str(), input.clone()),
        CaseInput::Code { .. } => return Err("code rows replay through the code route".into()),
    };
    AbsolutePath::new(platform, cwd).map_err(|error| error.to_string())?;
    // Native corpus rows are normalized calls. Move their adapter-owned mode
    // into metadata; production adapters never take it from raw arguments.
    let match_original = if let Some(object) = input.as_object_mut()
        && let Some(mode) = object.remove("match_original")
    {
        if tool != "Edit" {
            return Err("original matching requires an Edit batch".into());
        }
        mode.as_bool()
            .ok_or_else(|| "invalid original matching mode".to_owned())?
    } else {
        false
    };
    ToolCallInput::new(SchemaVersion::V1, tool, input, cwd, None)
        .map(|input| {
            if match_original {
                input.with_original_file_edits()
            } else {
                input
            }
        })
        .map_err(|error| error.to_string())
}

/// Hold an engine decision to the row's expectation. Structural expectations
/// are checked against typed guard evidence: a `NoFlows` row must show no exact
/// public transfer between payload groups, and a guardless block must be the
/// reducer's structural verdict rather than an attributed one.
pub(crate) fn expectation_matches(
    expected: &Expectation,
    result: &DecisionResult,
) -> Result<(), String> {
    match expected {
        Expectation::NoFlows => match result.guard_evidence() {
            Some(Ok(evidence)) if no_intergroup_public_transfer(evidence) => Ok(()),
            Some(Ok(_)) => Err("expected no public flows between payload groups".into()),
            Some(Err(error)) => Err(format!("guard evidence invalid: {error:?}")),
            None => Err("decided without guard evidence".into()),
        },
        Expectation::Decision {
            verdict,
            guard,
            coverage,
            guards,
            refusal,
        } => {
            let actual_verdict = result.core().verdict();
            let expected_verdict = match verdict {
                ExpectedVerdict::Block => Verdict::Block,
                ExpectedVerdict::Delegate => Verdict::Delegate,
            };
            if actual_verdict != expected_verdict {
                return Err(format!(
                    "expected {expected_verdict:?}, got {actual_verdict:?} ({}); guards={:?}; warnings={:?}; gaps={:?}",
                    result.core().reason(),
                    result
                        .core()
                        .policy_attributions()
                        .iter()
                        .map(nah_proto::decision::GuardAttribution::name)
                        .collect::<Vec<_>>(),
                    result.warnings(),
                    gap_codes(result),
                ));
            }
            if let Some(coverage) = coverage {
                let expected_coverage = match coverage {
                    ExpectedCoverage::Full => Coverage::Full,
                    ExpectedCoverage::Partial => Coverage::Partial,
                };
                if result.core().coverage() != expected_coverage
                    && !matches!(
                        (expected_coverage, result.core().coverage()),
                        (Coverage::Partial, Coverage::Full)
                    )
                {
                    return Err(format!(
                        "expected {expected_coverage:?} coverage, got {:?}; gaps={:?}",
                        result.core().coverage(),
                        gap_codes(result),
                    ));
                }
            }
            if let Some(refusal) = refusal
                && result.blocking_refusal() != Some(*refusal)
            {
                return Err(format!(
                    "expected block caused by {refusal:?}, got {:?}",
                    result.blocking_refusal()
                ));
            }
            let firing = result
                .core()
                .policy_attributions()
                .iter()
                .map(nah_proto::decision::GuardAttribution::name)
                .collect::<BTreeSet<_>>();
            if let Some(guards) = guards
                && firing != guards.iter().map(String::as_str).collect()
            {
                return Err(format!(
                    "expected exactly firing guards {guards:?}, got {firing:?}"
                ));
            }
            if let Some(guard) = guard
                && !firing.contains(guard.as_str())
            {
                return Err(format!("expected firing guard `{guard}`, got {firing:?}"));
            }
            // A row naming no guard expects a block without a shipped rule
            // leading it. A self rule may lead shipped rules that matched the
            // same call.
            if *verdict == ExpectedVerdict::Block
                && guard.is_none()
                && !result.core().policy_attributions().is_empty()
                && !nah_proto::decision::led_by_self_rule(result.core().reason())
            {
                return Err("expected structural block".into());
            }
            Ok(())
        }
    }
}

fn gap_codes(result: &DecisionResult) -> Vec<String> {
    result
        .guard_evidence()
        .and_then(Result::ok)
        .map(|evidence| {
            evidence
                .graph()
                .gaps
                .iter()
                .map(|gap| format!("{:?}/{}", gap.category, gap.code))
                .collect()
        })
        .unwrap_or_default()
}

/// No exact value or byte transfer connects two public occurrences of
/// different payload groups.
pub(crate) fn no_intergroup_public_transfer(evidence: &GuardEvidence) -> bool {
    let graph = evidence.graph();
    let public = evidence.public_selection();
    graph.relations.iter().all(|relation| {
        if relation.certainty != Certainty::Exact {
            return true;
        }
        if !matches!(
            relation.kind,
            RelationKind::ValueDependence
                | RelationKind::ByteTransfer
                | RelationKind::ContentPreservingTransfer
        ) {
            return true;
        }
        let Some(from) = graph
            .occurrences
            .iter()
            .find(|occurrence| occurrence.id == relation.from)
        else {
            return true;
        };
        let Some(to) = graph
            .occurrences
            .iter()
            .find(|occurrence| occurrence.id == relation.to)
        else {
            return true;
        };
        if !public.occurrences.contains(&from.id) || !public.occurrences.contains(&to.id) {
            return true;
        }
        let Some(from_call) = graph.calls.iter().find(|call| call.id == from.call) else {
            return true;
        };
        let Some(to_call) = graph.calls.iter().find(|call| call.id == to.call) else {
            return true;
        };
        match (&from_call.payload_group, &to_call.payload_group) {
            (
                nah_proto::effects::Knowledge::Known(from),
                nah_proto::effects::Knowledge::Known(to),
            ) => from == to,
            _ => false,
        }
    })
}

/// Case ids listed under `## Expected-fail` in `ledger`, the text of
/// `corpus/TRIAGE.md`, with a ledger error for each duplicate id.
pub fn expected_fail_ids(ledger: &str) -> (BTreeSet<&str>, Vec<String>) {
    let mut in_expected_fail = false;
    let mut ids = BTreeSet::new();
    let mut errors = Vec::new();
    for line in ledger.lines() {
        if line == "## Expected-fail" {
            in_expected_fail = true;
            continue;
        }
        if in_expected_fail && line.starts_with("## ") {
            in_expected_fail = false;
        }
        let Some(id) = in_expected_fail
            .then_some(line)
            .and_then(|line| line.strip_prefix("- `"))
            .and_then(|line| line.split_once('`'))
            .map(|(id, _)| id)
        else {
            continue;
        };
        if !ids.insert(id) {
            errors.push(format!("duplicate expected-fail `{id}`"));
        }
    }
    (ids, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nah_cli::decide_replay;

    #[test]
    fn refusal_expectation_requires_the_refusal_to_cause_the_block() {
        let dir = crate::corpus_dir();
        let fixtures = crate::load_fixtures(&dir.join("FIXTURES.json")).unwrap();
        let mut case = crate::load_cases(&dir)
            .unwrap()
            .into_iter()
            .find(|case| case.id == "self-protection.critical.startup-nest-subshell")
            .unwrap();
        let decide = |case: &CorpusCase, inspect: fn(&CorpusCase, &DecisionResult)| {
            inspect_case_decision(case, &fixtures, None, CommandShell::Bash, |decision| {
                inspect(case, decision);
            })
            .unwrap_or_else(|_| panic!("refusal fixture must decide"));
        };
        decide(&case, |case, decision| {
            assert!(expectation_matches(&case.expected, decision).is_ok());
        });
        let CaseInput::Command(nest) = case.input.clone() else {
            unreachable!()
        };
        case.input = CaseInput::Command(format!("chmod 000 ~/.local/bin/nah; {nest}"));
        decide(&case, |case, decision| {
            assert_eq!(decision.core().verdict(), Verdict::Block);
            assert!(
                decision
                    .refusals()
                    .iter()
                    .any(|refusal| refusal.code() == "nesting-limit")
            );
            assert_eq!(decision.blocking_refusal(), None);
            assert!(
                expectation_matches(&case.expected, decision)
                    .unwrap_err()
                    .contains("expected block caused by")
            );
        });
    }

    #[test]
    fn duplicate_ledger_ids_are_reported() {
        let ledger = "## Expected-fail\n\n- `exec.x` — reason\n- `exec.x`\n";
        let (ids, errors) = expected_fail_ids(ledger);
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), ["exec.x"]);
        assert_eq!(errors, ["duplicate expected-fail `exec.x`"]);
    }

    /// A PATH-selected `rm` raises its dangers by name however the PATH entry
    /// is spelled, but only an entry that names a trusted bin directory lends
    /// it the identity an excuse needs. The host certifies the two `rm` files,
    /// which the fixture does not declare. `rm -rf /` blocks under every
    /// spelling. The missing-tree excuse clears `rm -rf /srv/absent` for `rm`
    /// found in `/usr/local/bin` or `/usr/bin/../bin`, and holds it back when
    /// the entry climbs out of a possible symlink (`link/..`).
    #[test]
    fn path_selected_rm_raises_dangers_but_earns_excuses_only_from_trusted_spellings() {
        use nah_proto::effinterp_proto::{
            Fact, ObservationOutcome, PathFact, PathKind, PathTarget,
        };

        struct Certified(std::sync::Arc<dyn nah_cli::ObservationResolver>);
        impl nah_cli::ObservationResolver for Certified {
            fn observe(
                &self,
                query: &nah_proto::effinterp_proto::ObservationQuery,
                budget: nah_cli::ObservationBudget,
            ) -> ObservationOutcome {
                if let nah_proto::effinterp_proto::ObservationQuery::Path { path } = query
                    && (path == "/usr/local/bin/rm" || path == "/usr/bin/rm")
                {
                    return ObservationOutcome::Path(PathFact {
                        entry: path.clone(),
                        kind: PathKind::File,
                        followed: Fact::Known(PathTarget {
                            path: path.clone(),
                            kind: Fact::Known(PathKind::File),
                        }),
                        link_text: None,
                        executable: Some(true),
                        folds_case: None,
                    });
                }
                self.0.observe(query, budget)
            }
        }

        let fixtures = crate::load_fixtures(&crate::corpus_dir().join("FIXTURES.json")).unwrap();
        // `machine/outside-home-delete` is on, so `rm -rf /srv/absent` blocks
        // unless the missing-tree excuse clears it.
        let ctx_fixture = &fixtures.ctx_fixtures["factory-outside-home-delete-on-linux-v1"];
        let observation_fixture = &fixtures.observation_fixtures["missing-delete-linux-v1"];
        let ctx = ctx_fixture.context().unwrap();
        let sources = observation_fixture.sources(ctx.home()).unwrap();
        for (command, verdict) in [
            ("PATH=/usr/local/bin rm -rf /", Verdict::Block),
            ("PATH=/usr/bin/../bin rm -rf /", Verdict::Block),
            ("PATH=/usr/local/bin/link/.. rm -rf /", Verdict::Block),
            ("env PATH=/usr/local/bin/link/.. rm -rf /", Verdict::Block),
            ("PATH=/usr/local/bin rm -rf /srv/absent", Verdict::Delegate),
            ("PATH=/usr/bin/../bin rm -rf /srv/absent", Verdict::Delegate),
            (
                "PATH=/usr/local/bin/link/.. rm -rf /srv/absent",
                Verdict::Block,
            ),
            (
                "env PATH=/usr/local/bin/link/.. rm -rf /srv/absent",
                Verdict::Block,
            ),
        ] {
            let input = ToolCallInput::new(
                SchemaVersion::V1,
                "Bash",
                serde_json::json!({ "command": command }),
                &observation_fixture.cwd,
                None,
            )
            .unwrap();
            let result = decide_replay(
                &input,
                &ctx,
                ctx_fixture.enforcement(),
                &sources,
                std::sync::Arc::new(Certified(observation_fixture.observations())),
                |request| observation_fixture.observation(request),
            );
            assert_eq!(result.core().verdict(), verdict, "{command}");
        }
    }

    #[test]
    fn malformed_input_is_an_ordinary_delegate() {
        let home = AbsolutePath::new(Platform::Linux, "/repo").unwrap();
        let ctx =
            nah_proto::ctx::Ctx::new(Platform::Linux, home, nah_cli::all_rules_disabled()).unwrap();
        let input = ToolCallInput::new(
            SchemaVersion::V1,
            "Bash",
            serde_json::json!({}),
            "/repo",
            None,
        )
        .unwrap();
        let result = nah_cli::decide_with(&input, &ctx, |_| {
            unreachable!("malformed Bash input stops before observation")
        });

        let Ok(result) = require_healthy(result) else {
            panic!("malformed input is not an evaluation failure");
        };
        assert_eq!(result.core().verdict(), Verdict::Delegate);
        assert!(result.failures().is_empty());
    }
}
