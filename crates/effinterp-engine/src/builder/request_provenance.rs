use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, ByteSpan, Domain,
    ExecutionNodeRef, ProvenanceKind, ProvenanceNode, ProvenanceRef,
};

use super::PlanBuilder;

/// Provenance of the exact source buffer an execution analyzes.
#[derive(Clone)]
pub(crate) enum SourceAuthorship {
    External,
    Subject,
    Mixed(Rc<[ByteSpan]>),
}

impl From<bool> for SourceAuthorship {
    fn from(from_subject: bool) -> Self {
        if from_subject {
            Self::Subject
        } else {
            Self::External
        }
    }
}

impl SourceAuthorship {
    pub(crate) fn is_subject(&self) -> bool {
        matches!(self, Self::Subject)
    }
}

impl PlanBuilder {
    /// The shell spelling of the operand a model named on an effect.
    pub(crate) fn effect_argument_spelling(
        &self,
        effect: &effinterp_proto::Effect,
    ) -> Option<&str> {
        let argv = self.execution_argv(effect.execution)?;
        effect.provenance.iter().find_map(|reference| {
            let ProvenanceKind::Argument { index } =
                self.provenance.get(reference.0 as usize)?.kind
            else {
                return None;
            };
            argv.get(index as usize).map(String::as_str)
        })
    }

    /// Authorship follows the source buffer, including byte ranges of mixed inputs.
    pub(crate) fn set_source_authorship(
        &mut self,
        node: ExecutionNodeRef,
        authorship: SourceAuthorship,
    ) {
        self.execution_source_authorship[node.0 as usize] = authorship;
    }

    /// Follow the lexical scope of the command. A function body can run in a
    /// different execution from the one that supplied its definition.
    fn lexical_source_scope(
        &self,
        mut scope: Option<ProvenanceRef>,
    ) -> Option<(ExecutionNodeRef, Option<ByteSpan>)> {
        let mut span = None;
        while let Some(reference) = scope {
            let node = self.provenance.get(reference.0 as usize)?;
            match node.kind {
                ProvenanceKind::SourceSpan { start, end } if span.is_none() => {
                    span = Some(ByteSpan { start, end });
                }
                ProvenanceKind::Execution { node } => {
                    return Some((ExecutionNodeRef(node), span));
                }
                _ => {}
            }
            scope = node.antecedents.first().copied();
        }
        Some((ExecutionNodeRef(0), span))
    }

    /// Whether the lexical source span, not its current caller, is request-authored.
    pub(crate) fn source_from_subject(&self, scope: Option<ProvenanceRef>) -> bool {
        let Some((execution, span)) = self.lexical_source_scope(scope) else {
            return false;
        };
        match &self.execution_source_authorship[execution.0 as usize] {
            SourceAuthorship::Subject => true,
            SourceAuthorship::External => false,
            SourceAuthorship::Mixed(ranges) => span.is_some_and(|span| {
                span.start < span.end
                    && ranges
                        .iter()
                        .any(|range| range.start <= span.start && span.end <= range.end)
            }),
        }
    }

    /// Identify the execution holding the exact request-authored shell buffer.
    /// In particular, a nested literal script has its own source coordinates;
    /// an observed external script is not part of the typed request.
    pub(crate) fn request_shell_source_execution(
        &self,
        scope: Option<ProvenanceRef>,
        source: &str,
    ) -> Option<ExecutionNodeRef> {
        let (execution, _) = self.lexical_source_scope(scope)?;
        (self.execution_source_authorship[execution.0 as usize].is_subject()
            && matches!(&self.execution_nodes[execution.0 as usize].subject,
                effinterp_proto::Subject::Shell { source: owned, .. } if owned == source))
        .then_some(execution)
    }

    pub(crate) fn mark_request_computation(&mut self, source: ProvenanceRef) -> bool {
        if self.source_from_subject(Some(source))
            && matches!(self.provenance[source.0 as usize].kind,
                ProvenanceKind::SourceSpan { start, end } if start < end)
        {
            self.request_computations.insert(source);
            true
        } else {
            false
        }
    }

    /// Follow only value antecedents. The execution that received an argument
    /// or environment binding also holds unrelated input and is not part of
    /// that value's proof.
    pub(crate) fn request_computation(&self, roots: &[ProvenanceRef]) -> Option<ProvenanceRef> {
        self.value_antecedent(roots, &self.request_computations)
    }

    pub(crate) fn mark_value_from_absence(&mut self, node: ProvenanceRef) {
        self.values_from_absence.insert(node);
    }

    pub(crate) fn value_depends_on_absence(&self, roots: &[ProvenanceRef]) -> bool {
        self.value_antecedent(roots, &self.values_from_absence)
            .is_some()
    }

    fn value_antecedent(
        &self,
        roots: &[ProvenanceRef],
        values: &BTreeSet<ProvenanceRef>,
    ) -> Option<ProvenanceRef> {
        if values.is_empty() || roots.is_empty() {
            return None;
        }
        let mut pending = roots.to_vec();
        let mut seen = BTreeSet::new();
        while let Some(reference) = pending.pop() {
            if values.contains(&reference) {
                return Some(reference);
            }
            if seen.insert(reference)
                && let Some(node) = self.provenance.get(reference.0 as usize)
                && matches!(
                    node.kind,
                    ProvenanceKind::Argument { .. } | ProvenanceKind::SourceSpan { .. }
                )
            {
                pending.extend(&node.antecedents);
            }
        }
        None
    }

    /// Whether a node `given` selects supplied the process nearest to
    /// `roots`: antecedents are followed from each root up to the first
    /// execution and no further, so a process that process started is not
    /// reached. The words its command expanded are that execution's own
    /// antecedents or those of its argument nodes.
    pub(crate) fn nearest_execution_given(
        &self,
        roots: &[ProvenanceRef],
        given: impl Fn(&ProvenanceNode) -> bool,
    ) -> bool {
        let given_any = |antecedents: &[ProvenanceRef]| {
            antecedents.iter().any(|antecedent| {
                self.provenance
                    .get(antecedent.0 as usize)
                    .is_some_and(&given)
            })
        };
        let mut pending = roots.to_vec();
        let mut seen = BTreeSet::new();
        while let Some(reference) = pending.pop() {
            let Some(node) = self.provenance.get(reference.0 as usize) else {
                continue;
            };
            if !seen.insert(reference) {
                continue;
            }
            if given(node) {
                return true;
            }
            if matches!(node.kind, ProvenanceKind::Execution { .. }) {
                if given_any(&node.antecedents)
                    || self.provenance.iter().any(|argument| {
                        matches!(argument.kind, ProvenanceKind::Argument { .. })
                            && argument.antecedents.contains(&reference)
                            && given_any(&argument.antecedents)
                    })
                {
                    return true;
                }
                continue;
            }
            pending.extend(&node.antecedents);
        }
        false
    }

    pub(crate) fn computed_command_attributes(
        &mut self,
        from_subject: bool,
        site: ProvenanceRef,
    ) -> BTreeMap<String, AttrValue> {
        if !from_subject {
            self.boundary_in_domain(
                Boundary {
                    reason: BoundaryReason::UNRESOLVED_COMMAND,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("process")],
                    provenance: vec![site],
                    limit: None,
                    detail: Some(
                        "program or code computed without proven request authorship".into(),
                    ),
                },
                "process",
            );
        }
        [
            (
                "derivation".into(),
                AttrValue::String("unresolved_command".into()),
            ),
            ("source_from_subject".into(), AttrValue::Bool(from_subject)),
        ]
        .into_iter()
        .collect()
    }

    /// Whether two effects name the same argument of the same invocation and
    /// share all other provenance. A filesystem argument also records the cwd
    /// that anchored it; that ancestry does not make it a different selector.
    /// Nor does the evidence of following a link the call made
    /// ([`Self::argument_provenance`]): the read of `sh out/run` beneath a
    /// made link follows it while the interpreter's code execution names no
    /// path to follow, yet both are the one script operand.
    pub(crate) fn effects_share_argument(&self, left: usize, right: usize) -> bool {
        let (left_effect, right_effect) = (&self.effects[left], &self.effects[right]);
        if left_effect.execution != right_effect.execution {
            return false;
        }
        let left = self.argument_provenance(&left_effect.provenance);
        let right = self.argument_provenance(&right_effect.provenance);
        left.len() == right.len() && left.iter().zip(&right).all(|(a, b)| {
            a == b
                || matches!(
                    (&self.provenance[a.0 as usize].kind, &self.provenance[b.0 as usize].kind),
                    (ProvenanceKind::Argument { index: a }, ProvenanceKind::Argument { index: b })
                        if a == b
                ) && self
                    .argument_owner(*a)
                    .is_some_and(|owner| self.argument_owner(*b) == Some(owner))
        })
    }

    /// An effect's provenance without the evidence of following links the
    /// call made: each followed-created-link model node
    /// ([`crate::FOLLOWED_CREATED_LINK_MODEL`]) and the link creations it
    /// cites. Effects of one operand follow such a link to different depths
    /// (a read reaches the target's file, a code execution may name no path),
    /// so that evidence says nothing about which operand they select.
    fn argument_provenance(&self, provenance: &[ProvenanceRef]) -> Vec<ProvenanceRef> {
        let followed = provenance
            .iter()
            .filter_map(|reference| {
                let node = self.provenance.get(reference.0 as usize)?;
                matches!(&node.kind, ProvenanceKind::ModelApplication { model }
                    if model == crate::FOLLOWED_CREATED_LINK_MODEL
                        || model == crate::UNBOUNDED_CREATED_LINK_MODEL)
                .then_some((*reference, node.antecedents.as_slice()))
            })
            .flat_map(|(model, cited)| std::iter::once(model).chain(cited.iter().copied()))
            .collect::<std::collections::BTreeSet<_>>();
        provenance
            .iter()
            .filter(|reference| !followed.contains(reference))
            .copied()
            .collect()
    }

    pub(crate) fn effect_has_argument(&self, effect: usize, argument: u32) -> bool {
        self.effects.get(effect).is_some_and(|effect| {
            effect.provenance.iter().any(|reference| {
                matches!(
                    self.provenance.get(reference.0 as usize).map(|node| &node.kind),
                    Some(ProvenanceKind::Argument { index }) if *index == argument
                )
            })
        })
    }

    /// The execution that owns an argument provenance node: every argument
    /// node carries its invocation's `Execution` scope node as an antecedent,
    /// so a forwarded argument's root can be attributed to the exact command
    /// that supplied it rather than to any invocation that happens to reuse
    /// the same argv index.
    fn argument_owner(&self, node: ProvenanceRef) -> Option<ExecutionNodeRef> {
        self.provenance
            .get(node.0 as usize)?
            .antecedents
            .iter()
            .find_map(|antecedent| {
                match self
                    .provenance
                    .get(antecedent.0 as usize)
                    .map(|node| &node.kind)
                {
                    Some(ProvenanceKind::Execution { node }) => Some(ExecutionNodeRef(*node)),
                    _ => None,
                }
            })
    }

    /// True when the effect uses a word `owner` forwarded from its `argument`:
    /// the effect's argument traces, through the argument nodes wrappers
    /// forward, to an argument that index owned by `owner`. `timeout 5 sh -c
    /// "$(...)"` runs its shell's code from argument 4. A chain that ends in a
    /// different invocation's argument of the same index is not a forward from
    /// `owner` and does not match.
    pub(crate) fn effect_has_forwarded_argument(
        &self,
        effect: usize,
        argument: u32,
        owner: ExecutionNodeRef,
    ) -> bool {
        let is_argument = |reference: &ProvenanceRef| {
            matches!(
                self.provenance
                    .get(reference.0 as usize)
                    .map(|node| &node.kind),
                Some(ProvenanceKind::Argument { .. })
            )
        };
        let Some(effect) = self.effects.get(effect) else {
            return false;
        };
        let mut pending = effect
            .provenance
            .iter()
            .filter(|reference| is_argument(reference))
            .flat_map(|reference| &self.provenance[reference.0 as usize].antecedents)
            .filter(|reference| is_argument(reference))
            .copied()
            .collect::<Vec<_>>();
        let mut seen = BTreeSet::new();
        while let Some(reference) = pending.pop() {
            if !seen.insert(reference) {
                continue;
            }
            let node = &self.provenance[reference.0 as usize];
            let forwarded = node
                .antecedents
                .iter()
                .filter(|antecedent| is_argument(antecedent))
                .copied()
                .collect::<Vec<_>>();
            if forwarded.is_empty() {
                if node.kind == (ProvenanceKind::Argument { index: argument })
                    && self.argument_owner(reference) == Some(owner)
                {
                    return true;
                }
            } else {
                pending.extend(forwarded);
            }
        }
        false
    }

    /// The `owner` argument a wrapped command's `child_index` was forwarded
    /// from: follow the `Argument` node the effect carries for that index
    /// through the `Argument` antecedents each wrapper appends, to the
    /// outermost one, and return its index only when that root belongs to
    /// `owner`. `None` when the effect carries no such argument or the chain
    /// terminates in another invocation, so an index a different command
    /// happens to reuse never maps onto `owner`'s word.
    pub(crate) fn forwarded_argument_root(
        &self,
        effect: usize,
        child_index: u32,
        owner: ExecutionNodeRef,
    ) -> Option<u32> {
        let argument_index = |reference: &ProvenanceRef| match self
            .provenance
            .get(reference.0 as usize)
            .map(|node| &node.kind)
        {
            Some(ProvenanceKind::Argument { index }) => Some(*index),
            _ => None,
        };
        let mut current = *self
            .effects
            .get(effect)?
            .provenance
            .iter()
            .find(|reference| argument_index(reference) == Some(child_index))?;
        loop {
            let next = self.provenance[current.0 as usize]
                .antecedents
                .iter()
                .find(|antecedent| argument_index(antecedent).is_some());
            match next {
                Some(next) => current = *next,
                None => {
                    return (self.argument_owner(current) == Some(owner))
                        .then(|| argument_index(&current))
                        .flatten();
                }
            }
        }
    }
}
