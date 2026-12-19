use std::collections::BTreeMap;

use effinterp_proto::{
    Bindings, CoverageLevel, Domain, EffectId, EffectTarget, ExecutionAssurance, ExecutionNodeRef,
    ResourceExpr, ResourceIdentity, ResourcePattern,
};

use crate::query::{
    Absence, Assertion, COVERAGE_SCHEMA_VERSION, Closure, ConditionPredicate, EffectRelation,
    EffectRelationship, Outcome, Refusal, Selector, Truth, Unknown, Witness,
};
use crate::validate::Budget;

use super::{Evaluator, success_path};

/// A selector's possible effects, by plan index, each with its selection or
/// the refusal selecting it met.
pub(super) type EffectSelections = Vec<(usize, Result<Truth, Refusal>)>;

/// Effect bindings and assertion depth inherited from the enclosing assertion.
pub(super) struct EffectBindingScope<'a> {
    pub(super) effect_bindings: &'a BTreeMap<String, usize>,
    pub(super) depth: usize,
    /// The relationship a candidate must have to one of `effect_bindings`.
    pub(super) related: Option<&'a EffectRelation>,
}

impl Evaluator<'_> {
    /// An effect assertion searches only the active scope, in plan order.
    pub(super) fn match_effect(
        &self,
        selector: &Selector,
        closure: Option<&Closure>,
        budget: &mut Budget,
    ) -> Result<Outcome, Refusal> {
        let mut unknowns = Vec::new();
        for &index in self.scope.borrow().iter() {
            let effect = &self.plan.effects[index];
            // An effect of another operation is never selected, so it is
            // never examined either.
            if !selector.operation.matches(effect.operation.as_str()) {
                continue;
            }
            budget.charge()?;
            match self.select_effect(index, selector)? {
                Truth::True => {
                    return Ok(Outcome::Match(Witness::Effect {
                        effect: effect.id.clone(),
                    }));
                }
                Truth::False => {}
                Truth::Unknown(reasons) => unknowns.extend(reasons),
            }
        }
        Ok(self.effect_absence(closure, unknowns))
    }

    /// An effect binding selects only within the active scope. It can see
    /// enclosing bindings and exposes its selected effect to its own assertion.
    pub(super) fn bind_effect(
        &self,
        name: &str,
        selector: &Selector,
        closure: Option<&Closure>,
        assertion: &Assertion,
        scope: EffectBindingScope<'_>,
        budget: &mut Budget,
    ) -> Result<Outcome, Refusal> {
        let mut unknowns = Vec::new();
        let cached = scope.related.is_none().then(|| self.selections(selector));
        let indices = match &cached {
            Some(candidates) => candidates.iter().map(|(index, _)| *index).collect(),
            None => self.scope.borrow().clone(),
        };
        for (position, index) in indices.into_iter().enumerate() {
            let selected = match (&cached, scope.related) {
                (Some(candidates), _) => {
                    budget.charge()?;
                    candidates[position].1.clone()?
                }
                (None, Some(related)) => {
                    if !selector
                        .operation
                        .matches(self.plan.effects[index].operation.as_str())
                    {
                        continue;
                    }
                    budget.charge()?;
                    self.relation(
                        scope.effect_bindings[&related.binding],
                        index,
                        related.relationship,
                    )
                    .and(|| self.select_effect(index, selector))?
                }
                (None, None) => unreachable!("an unrelated binding is cached"),
            };
            if selected == Truth::False {
                continue;
            }
            let effect = &self.plan.effects[index];
            let mut nested_bindings = scope.effect_bindings.clone();
            nested_bindings.insert(name.to_owned(), index);
            let nested =
                self.evaluate_assertion(assertion, &nested_bindings, scope.depth + 1, budget)?;
            match (selected, nested) {
                (Truth::True, Outcome::Match(witness)) => {
                    return Ok(Outcome::Match(Witness::BindEffect {
                        name: name.to_owned(),
                        effect: effect.id.clone(),
                        witness: Box::new(witness),
                    }));
                }
                (Truth::True, Outcome::NoMatch) | (Truth::Unknown(_), Outcome::NoMatch) => {}
                (Truth::True, Outcome::Indeterminate(reasons)) => unknowns.extend(reasons),
                (Truth::Unknown(reasons), Outcome::Match(_)) => unknowns.extend(reasons),
                (Truth::Unknown(mut reasons), Outcome::Indeterminate(nested)) => {
                    reasons.extend(nested);
                    unknowns.extend(reasons);
                }
                (_, Outcome::Refused(refusal)) => return Err(refusal),
                (Truth::False, _) => unreachable!("false candidates are skipped"),
            }
        }
        Ok(self.effect_absence(closure, unknowns))
    }

    /// The scoped effects `selector` does not rule out, in scope order. The
    /// search costs no steps: a binding charges one for each candidate it
    /// considers, never more than a scan of every effect would.
    fn selections(&self, selector: &Selector) -> std::rc::Rc<EffectSelections> {
        let key = selector as *const Selector;
        if let Some(candidates) = self.selections.borrow().get(&key) {
            return candidates.clone();
        }
        let candidates: std::rc::Rc<EffectSelections> = std::rc::Rc::new(
            self.scope
                .borrow()
                .iter()
                .filter(|&&index| {
                    selector
                        .operation
                        .matches(self.plan.effects[index].operation.as_str())
                })
                .filter_map(|&index| match self.select_effect(index, selector) {
                    Ok(Truth::False) => None,
                    selected => Some((index, selected)),
                })
                .collect(),
        );
        self.selections.borrow_mut().insert(key, candidates.clone());
        candidates
    }

    /// A related effect can lie outside the active scope of the bound effect.
    pub(super) fn match_related_effect(
        &self,
        binding: &str,
        relationship: EffectRelationship,
        selector: &Selector,
        closure: Option<&Closure>,
        effect_bindings: &BTreeMap<String, usize>,
        budget: &mut Budget,
    ) -> Result<Outcome, Refusal> {
        let bound = effect_bindings[binding];
        let mut unknowns = Vec::new();
        for (index, effect) in self.plan.effects.iter().enumerate() {
            if !selector.operation.matches(effect.operation.as_str()) {
                continue;
            }
            budget.charge()?;
            match self
                .relation(bound, index, relationship)
                .and(|| self.select_effect(index, selector))?
            {
                Truth::True => {
                    return Ok(Outcome::Match(Witness::RelatedEffect {
                        effect: effect.id.clone(),
                    }));
                }
                Truth::False => {}
                Truth::Unknown(reasons) => unknowns.extend(reasons),
            }
        }
        Ok(self.effect_absence(closure, unknowns))
    }

    /// Whether the effect at `index` stands in `relationship` to the bound
    /// effect at `bound`. Plan order is the order of `plan.effects`.
    fn relation(&self, bound: usize, index: usize, relationship: EffectRelationship) -> Truth {
        let (bound_effect, effect) = (&self.plan.effects[bound], &self.plan.effects[index]);
        if relationship.same_execution && effect.execution != bound_effect.execution
            || relationship.same_realm && effect.realm != bound_effect.realm
            || relationship.after && index <= bound
        {
            Truth::False
        } else if relationship.same_resource {
            same_resource(bound_effect, effect, self.schema_version.get())
        } else {
            Truth::True
        }
    }

    fn select_effect(&self, index: usize, selector: &Selector) -> Result<Truth, Refusal> {
        let effect = &self.plan.effects[index];
        let execution = self
            .plan
            .execution_graph
            .nodes
            .get(effect.execution.0 as usize);
        self.match_selector(
            selector,
            EffectTarget {
                operation: &effect.operation,
                resource: &effect.resource,
                attributes: &effect.attributes,
                realm: &effect.realm,
                modality: Some(effect.modality),
                request_assurance: Some(effect.request_assurance),
                condition: Some(&effect.condition),
                execution_assurance: execution.map(|node| node.assurance),
                process_table: execution.map(|node| node.process_table),
            },
            Some(effect.execution),
            self.bindings.get(&effect.execution),
            Some(&effect.id),
        )
    }

    /// An effect or occurrence selector preserves unknowns for requested
    /// evidence the target does not provide.
    pub(super) fn match_selector(
        &self,
        selector: &Selector,
        target: EffectTarget<'_>,
        execution: Option<ExecutionNodeRef>,
        bindings: Option<&Bindings>,
        effect: Option<&EffectId>,
    ) -> Result<Truth, Refusal> {
        if !selector.operation.matches(target.operation.as_str()) {
            return Ok(Truth::False);
        }
        let request_assurance = match (selector.request_assurance, target.request_assurance) {
            (None, _) => Truth::True,
            (Some(expected), Some(actual)) => (actual == expected).into(),
            (Some(_), None) => Truth::Unknown(vec![Unknown::RequestAssuranceUnavailable]),
        };
        let condition = match (selector.condition, target.condition) {
            (None, _) => Truth::True,
            (Some(ConditionPredicate::Unconditional), Some(actual)) => actual.is_none().into(),
            (Some(ConditionPredicate::Present), Some(actual)) => actual.is_some().into(),
            (Some(ConditionPredicate::SuccessPath), Some(actual)) => {
                success_path(actual.as_ref(), self.limits)?
            }
            (Some(ConditionPredicate::Complete), Some(None)) => Truth::True,
            (Some(ConditionPredicate::Complete), Some(Some(actual))) => {
                self.match_complete_condition(actual, 0)?
            }
            (Some(_), None) => Truth::Unknown(vec![Unknown::ConditionUnavailable]),
        };
        let modality = match (selector.modality, target.modality) {
            (None, _) => Truth::True,
            (Some(expected), Some(actual)) => (actual == expected).into(),
            (Some(_), None) => Truth::Unknown(vec![Unknown::ModalityUnavailable]),
        };
        let execution_assurance = match (selector.execution_assurance, target.execution_assurance) {
            (None, _) => Truth::True,
            (Some(ExecutionAssurance::Named), Some(actual)) => actual.names_program().into(),
            (Some(expected), Some(actual)) => (actual == expected).into(),
            (Some(_), None) => Truth::Unknown(vec![Unknown::ExecutionAssuranceUnavailable]),
        };
        let realm = match selector.realm {
            None => Truth::True,
            Some(expected) => expected.test(target.realm, target.process_table),
        };
        let resource = self.match_resource_predicate(
            &selector.resource,
            target,
            execution,
            bindings,
            effect,
            0,
        )?;
        let attributes = selector
            .attributes
            .iter()
            .try_fold(Truth::True, |truth, predicate| {
                truth.and(|| Ok(predicate.test(target.attributes)))
            })?;
        request_assurance
            .and(|| Ok(condition))?
            .and(|| Ok(modality))?
            .and(|| Ok(execution_assurance))?
            .and(|| Ok(realm))?
            .and(|| Ok(resource))?
            .and(|| Ok(attributes))
    }

    /// The bench scores under `Absence::Closure`; Nah's guards use `Absence::Conclusive` and state their excuses' proofs themselves.
    fn effect_absence(&self, closure: Option<&Closure>, unknowns: Vec<Unknown>) -> Outcome {
        if !unknowns.is_empty() {
            return Outcome::Indeterminate(unknowns);
        }
        let domain = match (self.absence.get(), closure) {
            (Absence::Conclusive, _) => return Outcome::NoMatch,
            (Absence::Closure, Some(Closure::DomainFullOrBoundaryFree { domain })) => domain,
            (Absence::Closure, None) => unreachable!("validation requires a closure"),
        };
        let full = self.plan.coverage.level(&Domain(domain.clone())) == Some(CoverageLevel::Full);
        if full || self.plan.boundaries.is_empty() {
            Outcome::NoMatch
        } else {
            Outcome::Indeterminate(vec![Unknown::DomainNotClosed {
                domain: domain.clone(),
            }])
        }
    }
}

/// Whether `related` names `bound`'s resource: equal concrete identities in
/// one realm, or from schema 6 one filesystem pattern spelled alike. Any
/// other pattern, union or symbolic resource, or a cloud resource whose ID is
/// unstated, proves neither answer.
fn same_resource(
    bound: &effinterp_proto::Effect,
    related: &effinterp_proto::Effect,
    schema_version: u32,
) -> Truth {
    if bound.realm != related.realm {
        return Truth::False;
    }
    match (&bound.resource, &related.resource) {
        (ResourceExpr::Concrete { identity: bound }, ResourceExpr::Concrete { identity })
            if ![bound, identity].iter().any(|identity| {
                matches!(identity, ResourceIdentity::CloudResource { id: None, .. })
            }) =>
        {
            (bound == identity).into()
        }
        (
            pattern @ ResourceExpr::Pattern {
                pattern: ResourcePattern::FsPath { .. },
            },
            related,
        ) if schema_version >= COVERAGE_SCHEMA_VERSION && pattern == related => Truth::True,
        _ => Truth::Unknown(vec![Unknown::SameResourceUnavailable {
            effect: related.id.clone(),
        }]),
    }
}
