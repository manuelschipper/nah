use std::collections::BTreeMap;

use effinterp_matcher::{Absence, Evaluator, Outcome, QueryLimits};
use nah_proto::guard_host::GuardHostFacts;

use super::Qualification;

/// Auto-run configuration plans also qualify for hidden or decoded execution.
/// Shell profile plans here qualify only for remote execution.
pub(super) fn written_content_qualifies(
    host: &dyn GuardHostFacts,
    effect: usize,
    autorun: bool,
) -> Qualification {
    let mut plans = host
        .written_command_plans(effect)
        .iter()
        .filter(|command| command.autorun_hidden_characters.is_some() == autorun)
        .peekable();
    if plans.peek().is_none() {
        return Qualification::NoMatch;
    }
    let mut assertions = crate::flow_guards::remote_execution_assertions();
    if autorun {
        assertions.extend(crate::flow_guards::decoded_execution_assertions());
        assertions.extend(crate::execution_guards::opaque_execution_assertions());
    }
    let query = effinterp_matcher::Query::new(effinterp_matcher::Assertion::Any { assertions });
    let mut result = Qualification::NoMatch;
    for command in plans {
        if command.autorun_hidden_characters == Some(true) {
            return Qualification::Match;
        }
        let plan = &command.plan;
        let evaluator = Evaluator::new(
            plan,
            BTreeMap::new(),
            &effinterp_matcher::NoLabels,
            QueryLimits::default(),
        );
        match evaluator.evaluate_in(
            &query,
            &(0..plan.effects.len()).collect::<Vec<_>>(),
            Absence::Conclusive,
        ) {
            Outcome::Match(_) => return Qualification::Match,
            Outcome::Indeterminate(_) => result = Qualification::Indeterminate,
            _ => {}
        }
    }
    result
}
