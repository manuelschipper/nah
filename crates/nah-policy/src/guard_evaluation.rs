//! Shipped guard evaluation combines matcher queries, qualifiers and host
//! rules over one engine plan. It returns typed matches and the gaps named
//! by indeterminate guards.
//!
//! The matcher answers each clause's query. What the query language cannot
//! state stays in [`QueryQualifier`]. The bridge supplies labels, per-effect
//! reach and observed paths through [`GuardHostFacts`]. Evaluation does no I/O.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_matcher::{
    Absence, Evaluator, LabelProvider, Outcome, QueryLimits, Refusal, Selector, Witness,
};
use nah_proto::effects::{CallId, EvidenceError};
use nah_proto::effinterp_proto::{EffectId, Plan};
use nah_proto::guard_host::{GuardHostFacts, MatchedPart, ShippedGuardGap, ShippedGuardMatches};
use nah_proto::labels::SelfRule;

use crate::registry::{GuardDefinition, self_guard_definitions, shipped_guard_definitions};

mod causal_plan_index;
mod credential_authentication;
mod direct_path_restoration;
mod filesystem_host_rule;
mod git_loss;
mod git_path;
mod github_release;
mod project_delete;
mod query_qualifiers;
mod written_content;

use causal_plan_index::CausalPlanIndex;
use filesystem_host_rule::filesystem_host_rule_holds;
pub(crate) use query_qualifiers::Qualification;
pub use query_qualifiers::QueryQualifier;
use query_qualifiers::{binding_clause_qualifiers_hold, qualify_guard_call, qualify_guard_effect};

/// The shipped guard registry, built and validated once: the definitions
/// `shipped_guard_definitions` returns, and their rule IDs in catalog order.
pub struct ShippedGuards {
    definitions: Vec<GuardDefinition>,
    extensions: Vec<usize>,
    rules: Vec<&'static str>,
    self_guards: Vec<(SelfRule, GuardDefinition)>,
}

impl Default for ShippedGuards {
    fn default() -> Self {
        Self::new()
    }
}

impl ShippedGuards {
    pub fn new() -> Self {
        let (definitions, extensions) = shipped_guard_definitions();
        let mut rules = definitions
            .iter()
            .map(|definition| (definition.guard, definition.rule))
            .collect::<Vec<_>>();
        rules.sort_unstable();
        rules.dedup();
        let rules = rules.into_iter().map(|(_, rule)| rule).collect();
        Self {
            definitions,
            extensions,
            rules,
            self_guards: self_guard_definitions(),
        }
    }

    /// Every shipped rule part, in evaluation order.
    pub fn definitions(&self) -> &[GuardDefinition] {
        &self.definitions
    }

    /// The 1.x guard whose matching this part carries. A 2.0 extension may
    /// inherit its switch but cannot stand in for a match of that guard.
    pub fn legacy_match_guard(&self, part: usize) -> Option<&'static str> {
        legacy_match_guard_core(
            self.extensions.contains(&part),
            self.definitions[part].replaces,
        )
    }

    /// The shipped rule IDs, by guard in catalog order and then by name.
    pub fn rule_ids(&self) -> &[&'static str] {
        &self.rules
    }

    /// Whether `rule` is on in a fresh install: every shipped rule except
    /// those [`crate::registry::OFF_BY_DEFAULT`] names.
    pub fn on_by_default(&self, rule: &str) -> bool {
        !crate::registry::OFF_BY_DEFAULT.contains(&rule)
    }

    /// Whether `rule` runs under `settings`: its switch, or its default.
    pub fn is_on(&self, settings: &nah_proto::ctx::GuardSettings, rule: &str) -> bool {
        settings.rule_on(rule, self.on_by_default(rule))
    }

    /// The parts of the rule `rule`, in evaluation order.
    pub fn parts(&self, rule: &str) -> impl Iterator<Item = &GuardDefinition> {
        self.definitions
            .iter()
            .filter(move |definition| definition.rule == rule)
    }

    /// Every selector of every clause, with whether its definition names a
    /// gap; the bridge uses it to decide which effects' gaps a guard owns.
    pub fn gap_owners(&self) -> Vec<(bool, &Selector)> {
        let mut owners = Vec::new();
        for definition in &self.definitions {
            let names_gap = definition.gap_code.is_some();
            for clause in &definition.clauses {
                clause
                    .query
                    .visit_effect_selectors(|selector| owners.push((names_gap, selector)));
            }
        }
        owners
    }

    /// Evaluates every shipped guard over `plan`, in definition order, with one
    /// matcher evaluator built for the plan. Each clause is answered against a
    /// scope of the unchanged plan's effects, so effect indices and occurrences
    /// stay those of the whole plan. Absence is conclusive: boundaries are not
    /// consulted, as absent effects are absent among Nah's facts, and an
    /// indeterminate definition names its gap by `gap_code`. A clause that
    /// runs out of matcher work leaves its guard in `exceeded` unless another
    /// clause matches. Guards share the evaluator's step budget in definition
    /// order, so one that spends it leaves each later guard only its own
    /// steps; any other refusal is an invalid query and exceeds the evidence
    /// limit.
    pub fn evaluate(
        &self,
        plan: &Plan,
        labels: &dyn LabelProvider,
        host: &dyn GuardHostFacts,
    ) -> Result<ShippedGuardMatches, EvidenceError> {
        self.evaluate_within(plan, labels, host, QueryLimits::default())
    }

    /// [`Self::evaluate`] under the caller's matcher work limits.
    pub fn evaluate_within(
        &self,
        plan: &Plan,
        labels: &dyn LabelProvider,
        host: &dyn GuardHostFacts,
        limits: QueryLimits,
    ) -> Result<ShippedGuardMatches, EvidenceError> {
        let index = CausalPlanIndex::new(plan);
        let evaluator = Evaluator::new(plan, host.matcher_bindings(), labels, limits);
        let mut matches = self.match_self_guards(&index, &evaluator, host)?;
        // The effects each rule that describes every effect matched, across
        // all its parts. Each such rule is one rule on or off as a whole, so
        // every part that matched runs whenever the rule does.
        let mut rule_effects = BTreeMap::<&'static str, Vec<usize>>::new();
        // The parts whose hidden-character clause matched and gave their reason.
        let mut hidden_character_parts = Vec::new();
        for (part, definition) in self.definitions.iter().enumerate() {
            let mut unknown_calls = BTreeSet::new();
            let mut matched = false;
            let mut reason = None;
            let mut exceeded = false;
            // Any clause, whatever it scopes, whose answer stayed
            // indeterminate. Only per-effect clauses name a gap
            // (`unknown_calls`); this records the rest as well.
            let mut indeterminate = false;
            'clauses: for clause in &definition.clauses {
                // A clause that binds effects relates one effect to others in
                // the plan, a listener beside a download or a route into an
                // execution, so it is scoped to every effect it may bind and
                // names the effect it bound. These clauses name no gap. The
                // host rule is not a property of one match here: an effect it
                // rejects is never an effect the clause can bind, though
                // another effect it binds can still be related to it.
                if clause.query.binds_effects() {
                    let scope = (0..plan.effects.len())
                        .filter(|&effect| {
                            clause.host.as_ref().is_none_or(|rule| {
                                filesystem_host_rule_holds(plan, host, rule, effect)
                            }) && binding_clause_qualifiers_hold(
                                &index,
                                host,
                                &evaluator,
                                effect,
                                &clause.qualifiers,
                            )
                        })
                        .collect::<Vec<_>>();
                    match evaluator.evaluate_in(&clause.query, &scope, Absence::Conclusive) {
                        Outcome::Match(witness) => {
                            let bound = bound_effect(&witness)
                                .expect("a binding clause's witness names its bound effect");
                            let bound = plan.effects.iter().position(|effect| &effect.id == bound);
                            matched = bound.is_some();
                            reason = bound.and_then(|effect| {
                                crate::secret_guards::staging_reason(
                                    definition.rule,
                                    plan,
                                    host,
                                    effect,
                                )
                                .or_else(|| {
                                    crate::secret_guards::file_reason(
                                        definition.rule,
                                        plan,
                                        host,
                                        effect,
                                    )
                                })
                            });
                            break 'clauses;
                        }
                        Outcome::Refused(Refusal::WorkLimit) => exceeded = true,
                        Outcome::Refused(_) => return Err(EvidenceError::ExceedsLimit),
                        Outcome::Indeterminate(_) => indeterminate = true,
                        Outcome::NoMatch => {}
                    }
                    continue;
                }
                // A clause that names no effect states a fact about the call
                // itself, so it is answered once over the plan, and its
                // qualifiers read the call rather than an effect.
                if clause.query.effect_selectors().is_empty() {
                    match evaluator.evaluate_in(&clause.query, &[], Absence::Conclusive) {
                        Outcome::Match(_) if qualify_guard_call(host, &clause.qualifiers) => {
                            matched = true;
                            if clause.qualifiers.iter().any(|qualifier| {
                                matches!(qualifier, QueryQualifier::RetypedCredential)
                            }) {
                                reason =
                                    Some(crate::secret_guards::RETYPED_CREDENTIAL_REASON.into());
                            }
                            if clause.qualifiers.iter().any(|qualifier| {
                                matches!(qualifier, QueryQualifier::HiddenCharacters)
                            }) {
                                reason = Some(crate::execution_guards::hidden_characters_reason(
                                    &host.command_hidden_characters(),
                                ));
                                hidden_character_parts.push(part);
                            }
                            break 'clauses;
                        }
                        Outcome::Refused(Refusal::WorkLimit) => exceeded = true,
                        Outcome::Refused(_) => return Err(EvidenceError::ExceedsLimit),
                        Outcome::Indeterminate(_) => indeterminate = true,
                        Outcome::Match(_) | Outcome::NoMatch => {}
                    }
                    continue;
                }
                // Any other clause is answered once per effect its selectors
                // name, scoped to that effect alone, so each match stays
                // independent of the other effects.
                for effect_index in evaluator.candidate_effects(&clause.query) {
                    let effect = &plan.effects[effect_index];
                    let query_outcome = match evaluator.evaluate_in(
                        &clause.query,
                        &[effect_index],
                        Absence::Conclusive,
                    ) {
                        Outcome::Match(_) => EffectQueryOutcome::Match,
                        Outcome::Indeterminate(_) => EffectQueryOutcome::Indeterminate,
                        Outcome::NoMatch => EffectQueryOutcome::NoMatch,
                        Outcome::Refused(Refusal::WorkLimit) => EffectQueryOutcome::WorkLimit,
                        Outcome::Refused(_) => EffectQueryOutcome::InvalidQuery,
                    };
                    let host_allows = query_outcome == EffectQueryOutcome::Match
                        && clause.host.as_ref().is_none_or(|rule| {
                            filesystem_host_rule_holds(plan, host, rule, effect_index)
                        });
                    let qual = if host_allows {
                        qualify_guard_effect(&index, host, effect_index, &clause.qualifiers)
                    } else {
                        Qualification::NoMatch
                    };
                    match step_effect_clause(query_outcome, host_allows, qual) {
                        EffectClauseStep::Match => {
                            matched = true;
                            // Its reason names every effect it
                            // matched, so the part keeps looking.
                            if crate::filesystem_guards::describes_every_filesystem_effect(
                                definition.rule,
                            ) {
                                let effects = rule_effects.entry(definition.rule).or_default();
                                if !effects.contains(&effect_index) {
                                    effects.push(effect_index);
                                }
                                continue;
                            }
                            reason =
                                crate::git_guards::push_reason(definition.rule, plan, effect_index)
                                    .or_else(|| {
                                        crate::secret_guards::staging_reason(
                                            definition.rule,
                                            plan,
                                            host,
                                            effect_index,
                                        )
                                    });
                            break 'clauses;
                        }
                        EffectClauseStep::UnknownCall => {
                            unknown_calls.insert(CallId(effect.execution.0));
                        }
                        EffectClauseStep::NoMatch => {}
                        EffectClauseStep::WorkLimit => exceeded = true,
                        EffectClauseStep::InvalidQuery => return Err(EvidenceError::ExceedsLimit),
                    }
                }
            }
            let disposition = resolve_part_disposition(
                matched,
                exceeded,
                indeterminate,
                !unknown_calls.is_empty(),
                definition.gap_code.is_some(),
            );
            if disposition.record_match {
                matches.matched.push(MatchedPart {
                    rule: definition.rule,
                    part,
                    reason,
                    finding: None,
                });
                continue;
            }
            if disposition.record_exceeded && !matches.exceeded.contains(&definition.rule) {
                matches.exceeded.push(definition.rule);
            }
            if disposition.record_indeterminate && !matches.indeterminate.contains(&definition.rule)
            {
                matches.indeterminate.push(definition.rule);
            }
            if disposition.emit_gaps
                && let Some(code) = definition.gap_code
            {
                matches
                    .gaps
                    .extend(unknown_calls.into_iter().map(|call| ShippedGuardGap {
                        call,
                        domain: definition.domain,
                        code,
                    }));
            }
        }
        for matched in &mut matches.matched {
            if let Some(effects) = rule_effects.get(matched.rule) {
                matched.reason = Some(crate::filesystem_guards::filesystem_effects_reason(
                    matched.rule,
                    plan,
                    host,
                    effects,
                ));
            }
        }
        // A rule with a hidden-character clause names the hidden characters
        // even where another clause or part of it matched first and leads with
        // its own reason. That clause holds whenever the root command's text
        // holds one, since only shell and PowerShell text is scanned.
        let hidden = host.command_hidden_characters();
        if !hidden.is_empty() {
            let mut leading = Vec::new();
            for matched in &mut matches.matched {
                if leading.contains(&matched.rule) {
                    continue;
                }
                leading.push(matched.rule);
                if !self.definitions.iter().any(|definition| {
                    definition.rule == matched.rule
                        && definition.clauses.iter().any(|clause| {
                            clause.qualifiers.iter().any(|qualifier| {
                                matches!(qualifier, QueryQualifier::HiddenCharacters)
                            })
                        })
                }) {
                    continue;
                }
                // Kept where another rule leads the block message.
                matched.finding = Some(crate::execution_guards::hidden_characters_finding(&hidden));
                if hidden_character_parts.contains(&matched.part) {
                    continue;
                }
                let reason = matched
                    .reason
                    .take()
                    .unwrap_or_else(|| self.definitions[matched.part].reason.to_owned());
                matched.reason = Some(crate::execution_guards::with_hidden_characters(
                    &reason, &hidden,
                ));
            }
        }
        Ok(matches)
    }

    /// [`Self::evaluate_within`] for the `self` rules alone, for code that
    /// only self-protection judges.
    pub fn evaluate_self_guards_within(
        &self,
        plan: &Plan,
        labels: &dyn LabelProvider,
        host: &dyn GuardHostFacts,
        limits: QueryLimits,
    ) -> Result<ShippedGuardMatches, EvidenceError> {
        self.match_self_guards(
            &CausalPlanIndex::new(plan),
            &Evaluator::new(plan, host.matcher_bindings(), labels, limits),
            host,
        )
    }

    /// The `self` rules whose query matches some effect of the plan. They are
    /// asked before the shipped parts, so no part's work leaves them without
    /// the evaluator's shared steps.
    fn match_self_guards(
        &self,
        index: &CausalPlanIndex<'_>,
        evaluator: &Evaluator<'_>,
        host: &dyn GuardHostFacts,
    ) -> Result<ShippedGuardMatches, EvidenceError> {
        let mut matches = ShippedGuardMatches::default();
        for (rule, definition) in &self.self_guards {
            let (mut matched, mut exceeded, mut indeterminate) = (false, false, false);
            for clause in &definition.clauses {
                let scope = evaluator
                    .candidate_effects(&clause.query)
                    .into_iter()
                    .filter(|&effect| {
                        clause.host.as_ref().is_none_or(|rule| {
                            filesystem_host_rule_holds(index.plan, host, rule, effect)
                        }) && binding_clause_qualifiers_hold(
                            index,
                            host,
                            evaluator,
                            effect,
                            &clause.qualifiers,
                        )
                    })
                    .collect::<Vec<_>>();
                match evaluator.evaluate_in(&clause.query, &scope, Absence::Conclusive) {
                    Outcome::Match(_) => matched = true,
                    Outcome::Refused(Refusal::WorkLimit) => exceeded = true,
                    Outcome::Refused(_) => return Err(EvidenceError::ExceedsLimit),
                    Outcome::Indeterminate(_) => indeterminate = true,
                    Outcome::NoMatch => {}
                }
            }
            if matched {
                matches.self_rules.push(*rule);
            } else if exceeded {
                matches.exceeded.push(rule.id());
            } else if indeterminate {
                matches.indeterminate.push(rule.id());
            }
        }
        Ok(matches)
    }

    /// Adds matches for lossy Git discards that no part of an enabled rule
    /// matched: whole-tree discards fall under their work rule (leaving
    /// whole-tree resets to their matched parts unless a hard reset has an
    /// unknown landing commit), and named or pathspec discards and
    /// unknown-target stash drops fall under that work rule's off-by-default
    /// strict sibling.
    pub fn with_unmatched_git_discards(
        &self,
        matches: &ShippedGuardMatches,
        plan: &Plan,
        discard_loses_nothing: &[bool],
        settings: &nah_proto::ctx::GuardSettings,
    ) -> ShippedGuardMatches {
        crate::git_guards::work_discards::with_unmatched_git_discards(
            self,
            matches,
            plan,
            discard_loses_nothing,
            settings,
        )
    }
}

/// The outermost effect a matched binding clause bound, or the effect an
/// unbound alternative beside its bindings selected.
fn bound_effect(witness: &Witness) -> Option<&EffectId> {
    match witness {
        Witness::BindEffect { effect, .. } | Witness::Effect { effect } => Some(effect),
        Witness::Any { witness, .. } => bound_effect(witness),
        Witness::All { witnesses } => witnesses.iter().find_map(bound_effect),
        _ => None,
    }
}

/// Pure legacy-guard mapping rule: a 2.0 extension never stands in for a 1.x
/// legacy guard even when it inherits its switch.
const fn legacy_match_guard_core<T: Copy>(is_extension: bool, replaces: Option<T>) -> Option<T> {
    if is_extension { None } else { replaces }
}

/// Compact tag of a per-effect matcher evaluation result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EffectQueryOutcome {
    Match,
    Indeterminate,
    NoMatch,
    WorkLimit,
    InvalidQuery,
}

/// Disposition of one effect evaluated against a guard clause, its host rule,
/// and its qualifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EffectClauseStep {
    Match,
    UnknownCall,
    NoMatch,
    WorkLimit,
    InvalidQuery,
}

/// Pure composition of matcher query outcome, host rule, and qualifiers for one
/// effect. Neither host rules nor qualifiers can ever fabricate a `Match` from
/// a non-matching or refused matcher outcome.
const fn step_effect_clause(
    query: EffectQueryOutcome,
    host_allows: bool,
    qualification: Qualification,
) -> EffectClauseStep {
    match query {
        EffectQueryOutcome::Match => {
            if !host_allows {
                EffectClauseStep::NoMatch
            } else {
                match qualification {
                    Qualification::Match => EffectClauseStep::Match,
                    Qualification::Indeterminate => EffectClauseStep::UnknownCall,
                    Qualification::NoMatch => EffectClauseStep::NoMatch,
                }
            }
        }
        EffectQueryOutcome::Indeterminate => EffectClauseStep::UnknownCall,
        EffectQueryOutcome::NoMatch => EffectClauseStep::NoMatch,
        EffectQueryOutcome::WorkLimit => EffectClauseStep::WorkLimit,
        EffectQueryOutcome::InvalidQuery => EffectClauseStep::InvalidQuery,
    }
}

/// Final recording actions for one shipped guard part after all its clauses run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PartDisposition {
    record_match: bool,
    record_exceeded: bool,
    record_indeterminate: bool,
    emit_gaps: bool,
}

/// Pure resolution of one guard part's accumulated flags into `ShippedGuardMatches`.
const fn resolve_part_disposition(
    matched: bool,
    exceeded: bool,
    indeterminate: bool,
    has_unknown_calls: bool,
    has_gap_code: bool,
) -> PartDisposition {
    if matched {
        PartDisposition {
            record_match: true,
            record_exceeded: false,
            record_indeterminate: false,
            emit_gaps: false,
        }
    } else {
        PartDisposition {
            record_match: false,
            record_exceeded: exceeded,
            record_indeterminate: indeterminate || has_unknown_calls,
            emit_gaps: has_unknown_calls && has_gap_code,
        }
    }
}

#[cfg(kani)]
mod kani_proofs;
