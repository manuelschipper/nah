//! Shell variable binding for assignments and pending writes from expansion.
//! The child modules own converted scalar and array assignments, declaration
//! attributes, individual builtins, loop bindings, and proofs about the paths
//! that reach a value.
//! Plan tests live in `tests/suite/shell.rs`, with producer flow in `flows.rs`
//! and array element provenance in `limits.rs` in the same suite.

use std::collections::BTreeSet;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, Domain, Port, ProvenanceKind, ProvenanceRef,
    ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::flow::FlowRef;
use crate::shell::disclosed_environment_reads::observe_xtrace_values;
use crate::shell::lex::{Seg, ShellSpan};
use crate::shell::saturation_memos::variable_saturation_key;
use crate::shell::shell_env::{BranchValue, ShellEnv, VarEntry};
use crate::shell::{CapturedName, Converted, Shell, parse};
use crate::word::{Word, WordPart};

use super::source_and_eval::expand_sourced_assignments;

mod array_assignment;
pub(in crate::shell) mod branch_coverage;
mod export_variable;
pub(in crate::shell) mod loop_variable_binding;
mod mapfile_builtin;
pub(in crate::shell) mod read_builtin;
mod scalar_assignment;
pub(super) mod transparent_writes;
pub(in crate::shell) mod variable_declaration;
pub(in crate::shell) mod variable_narrowing;

use array_assignment::bind_array_variable;
use variable_declaration::{CaseAttribute, convert_declared_case};

/// Cap on the candidate value lists an array binding retains.
const MAX_ARRAY_VALUES: usize = 3;

/// Cap on the earlier writes a binding keeps producers for.
const MAX_EARLIER_WRITES: usize = 16;

/// Cap on retained transparent conditional writes; a longer chain gives up the
/// coverage proof rather than growing unbounded.
const MAX_TRANSPARENT_WRITES: usize = 16;

impl Shell<'_> {
    /// Bind one assignment: a `NAME=(...)` literal binds the array, anything
    /// else the scalar. `NAME+=` extends a definite value or widens to unknown.
    pub(in crate::shell) fn bind_shell_assignment(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        assign: &parse::ShellAssignment,
        conditional: bool,
        guarded: bool,
        retain_conditional_word: bool,
    ) {
        if assign.subscript.is_none()
            && let [Seg::ArrayLit { source, span }] = assign.value.segs.as_slice()
        {
            let expansion = self.expand_array_literal(builder, env, source, *span);
            bind_array_variable(
                builder,
                env,
                assign.name.clone(),
                expansion.variants,
                assign.append,
                conditional,
                self.nest.limits.max_shell_words,
            );
            return;
        }
        let mut converted = self.convert_word(builder, env, &assign.value, false, true);
        if env.xtrace {
            observe_xtrace_values(builder, env, converted.producers.iter());
        }
        // A variable `declare` gave attributes converts every value assigned
        // to it later.
        if let Some(attributes) = env
            .reference_target(&assign.name)
            .and_then(|name| env.value_attributes.get(&name).copied())
        {
            if attributes.case != CaseAttribute::None {
                self.record_shell_locale_match(
                    builder,
                    env,
                    assign.span,
                    "shell_declared_case",
                    crate::locale_match::LocaleCategory::CharacterType,
                );
            }
            let written = converted.word.clone();
            convert_declared_case(&mut converted.word, attributes.case);
            for alt in &mut converted.alts {
                let mut word = Word::literal(std::mem::take(alt));
                convert_declared_case(&mut word, attributes.case);
                *alt = word.as_literal().unwrap_or_default().to_string();
            }
            if attributes.integer {
                // `+=` adds arithmetically, which the append below would
                // concatenate instead.
                converted.word = if assign.append {
                    Word::new(vec![WordPart::Unknown])
                } else {
                    self.declared_integer(env, &converted.word)
                };
                converted.alts.clear();
            }
            if converted.word != written {
                converted.captured_name = CapturedName::Hidden;
            }
        }
        if assign.subscript.is_some() {
            self.bind_array_element(builder, env, assign, converted, conditional, guarded);
            return;
        }
        // Use the actual short-circuit edge. A branch condition can also
        // describe an arm inferred to survive after the branch has joined.
        let word_condition = if conditional
            && retain_conditional_word
            && matches!(
                builder.condition_since(builder.condition_depth().saturating_sub(1)),
                Some(effinterp_proto::Condition::Atom { atom })
                    if atom.origin.kind == effinterp_proto::ConditionKind::ShortCircuit
            ) {
            builder.current_condition()
        } else {
            None
        };
        self.bind_scalar_assignment(
            builder,
            env,
            assign,
            converted,
            conditional,
            guarded,
            word_condition,
            false,
        );
    }

    /// Commit pending expansion assignments in order with the expanded
    /// word's provenance and producers.
    pub(in crate::shell) fn apply_pending_assigns(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        converted: &mut Converted,
        conditional: bool,
        guarded: bool,
    ) {
        for assign in converted.pending_assigns.drain(..) {
            bind_scalar_variable(
                builder,
                env,
                assign.name,
                assign.value,
                conditional,
                guarded,
                assign.span,
                converted.assign_nodes.clone(),
                converted.producers.clone(),
            );
        }
    }
}

/// A conditional scalar binding keeps producers of earlier writes on
/// paths where the new write may be skipped.
#[allow(clippy::too_many_arguments)]
pub(super) fn bind_scalar_variable(
    builder: &mut PlanBuilder,
    env: &mut ShellEnv,
    name: String,
    literal: Option<String>,
    conditional: bool,
    guarded: bool,
    span: ShellSpan,
    antecedents: Vec<ProvenanceRef>,
    mut producers: Vec<FlowRef>,
) -> bool {
    producers.extend(env.sourced_assignments.clone());
    let Some(name) = env.reference_target(&name) else {
        let node = builder.node(
            ProvenanceKind::SourceSpan {
                start: span.start,
                end: span.end,
            },
            &antecedents,
        );
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRESOLVED_SOURCE,
            class: BoundaryClass::Unresolved,
            scope: effinterp_proto::BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![
                Domain::new("environment"),
                Domain::new("process"),
                Domain::new("filesystem"),
            ],
            provenance: vec![node],
            limit: None,
            detail: Some("cyclic or unresolved nameref binding".into()),
        });
        return false;
    };
    // A readonly name keeps the value it was fixed with.
    if env.readonly.contains(&name) {
        return false;
    }
    // The shell expands `PS4` itself, before each command it traces.
    if name == "PS4" {
        env.observes_later_bindings = true;
        expand_sourced_assignments(builder);
    }
    if env.allexport {
        let condition = conditional.then(|| {
            builder
                .current_condition()
                .unwrap_or(effinterp_proto::Condition::Widened)
        });
        env.mark_exported(&name, condition);
    }
    // HOME stays exported for the life of a shell, so a plain assignment or
    // `read` reaches the next program. That is the home a runtime joins its
    // hooks onto. `export -n` and `unset` mark the name unexported, and a
    // later assignment does not put it back.
    if name == "HOME" && !env.unexported.contains(&name) {
        env.exported.insert(name.clone());
    }
    // Binding an exported name puts it back in the environment, as an
    // assignment does (`unset X; export X; read -r X`).
    if env.exported.contains(&name) {
        env.unexported.remove(&name);
        env.unexported_nodes.remove(&name);
    }
    if env.exported.contains(&name) {
        crate::flow::observe_shell_values(builder, Port::Property(name.clone()), producers.iter());
    }
    // Assigning PATH makes the shell forget every remembered location.
    if name == "PATH" {
        env.hashed.clear();
        env.hash_alternatives.clear();
    }
    // The binding is retained for the rest of the scope: its name and literal
    // are accounted memory. Refusal is reported here because a bare
    // assignment may be the last construct in the subject.
    if !builder.budget().try_charge_bytes(
        crate::limits::NODE_BYTES
            + name.len() as u64
            + literal.as_ref().map_or(0, |value| value.len()) as u64,
    ) {
        builder.note_saturated_at("max_analysis_bytes", Some((span.start, span.end)));
        return false;
    }
    env.unset.remove(&name);
    let previous = env.vars.get(&name);
    let mut branches = Vec::new();
    if conditional
        && !guarded
        && env.exhaustive_branch_writes
        && let Some(value) = &literal
        && let Some(condition @ effinterp_proto::Condition::Atom { .. }) =
            builder.current_condition()
        && let effinterp_proto::Condition::Atom { atom } = &condition
        && atom.origin.kind == effinterp_proto::ConditionKind::Branch
        && atom.exhaustive
    {
        let prior = previous.into_iter().flat_map(|entry| &entry.branches).filter(|branch| {
            matches!(&branch.condition, effinterp_proto::Condition::Atom { atom: old } if old.origin == atom.origin && old.arm != atom.arm)
        });
        let bytes = prior
            .clone()
            .map(|branch| crate::limits::NODE_BYTES + branch.value.len() as u64)
            .sum::<u64>();
        if builder.budget().try_charge_bytes(bytes) {
            branches.extend(prior.cloned());
            branches.push(BranchValue {
                value: value.clone(),
                condition,
                held_conditions: env.chain_held.clone(),
                span,
                antecedents: antecedents.clone(),
                producers: producers.clone(),
            });
        } else {
            builder.note_saturated_at("max_analysis_bytes", Some((span.start, span.end)));
        }
    }
    // Reaching a later operand of an && chain observes this assignment.
    // Retain its literal alongside the unknown value on paths that skip it.
    if branches.is_empty()
        && name == "PATH"
        && conditional
        && (guarded || !env.chain_held.is_empty())
        && let Some(value) = &literal
        && let Some(condition) = builder.current_condition()
    {
        let bytes = crate::limits::NODE_BYTES
            + value.len() as u64
            + condition.retained_bytes()
            + env
                .chain_held
                .iter()
                .map(effinterp_proto::Condition::retained_bytes)
                .sum::<u64>();
        if builder.budget().try_charge_bytes(bytes) {
            branches.push(BranchValue {
                value: value.clone(),
                condition,
                held_conditions: env.chain_held.clone(),
                span,
                antecedents: antecedents.clone(),
                producers: producers.clone(),
            });
        } else {
            builder.note_saturated_at("max_analysis_bytes", Some((span.start, span.end)));
        }
    }
    // A `&&`/`||`-guarded command may not have run at all; an assignment that
    // is merely inside a may-region still precedes any read within that
    // region (walk_may_region drops the suppression on exit).
    let script_set = !guarded || previous.is_some_and(|e| e.script_set);
    let mut may = previous.map(|e| e.may.clone()).unwrap_or_default();
    let value = match (&literal, conditional) {
        (Some(l), false) => {
            may = BTreeSet::from([l.clone()]);
            Some(l.clone())
        }
        (Some(l), true) => {
            may.insert(l.clone());
            None
        }
        (None, _) => None,
    };
    let unresolved_default_override =
        conditional && previous.is_some_and(|entry| entry.unresolved_default_override);
    // A write that may not have run leaves the producers earlier writes bound
    // on the paths that skip it. It still precedes every use inside its own
    // region, so its condition scopes where its producers stand alone; a write
    // under no recorded condition may have run anywhere.
    let producers_condition = (conditional || guarded).then(|| {
        let condition = builder
            .current_condition()
            .unwrap_or(effinterp_proto::Condition::Widened);
        match env.chain_alias.as_deref() {
            Some((actual, equivalent)) => equivalent_condition(condition, actual, equivalent),
            None => condition,
        }
    });
    let mut earlier_producers = Vec::new();
    if let (Some(condition), Some(previous)) = (&producers_condition, previous) {
        earlier_producers = previous.earlier_producers.clone();
        earlier_producers.push((
            previous.producers_condition.clone(),
            previous.producers.clone(),
        ));
        // A write this one's region contains ran before it or not at all.
        earlier_producers.retain(|(earlier, _)| {
            !earlier.as_ref().is_some_and(|earlier| {
                crate::shell::observed_producers::condition_implies(earlier, condition)
            })
        });
        // Past the cap the oldest writes fold into one that may have run anywhere.
        if earlier_producers.len() > MAX_EARLIER_WRITES {
            let folded = earlier_producers
                .drain(..earlier_producers.len() - MAX_EARLIER_WRITES + 1)
                .flat_map(|(_, producers)| producers)
                .collect();
            earlier_producers.insert(0, (Some(effinterp_proto::Condition::Widened), folded));
        }
    }
    // A write that may not have run keeps its literal for the uses where it
    // certainly did.
    let conditional_literal = producers_condition
        .as_ref()
        .and(value.is_none().then_some(literal))
        .flatten();
    env.vars.insert(
        name,
        VarEntry {
            nameref: false,
            branches,
            saturation_key: variable_saturation_key(
                value.as_deref(),
                &may,
                None,
                true,
                unresolved_default_override,
            ),
            unresolved_default_override,
            value,
            conditional_literal,
            may,
            word: None,
            word_condition: None,
            conditional_word: None,
            span,
            node: None,
            antecedents,
            producers,
            producers_condition,
            earlier_producers,
            script_set,
            script_may_set: true,
            captured_name: CapturedName::Visible,
            transparent_writes: Vec::new(),
        },
    );
    true
}

/// `condition` with the term `actual` restated as `equivalent`.
fn equivalent_condition(
    condition: effinterp_proto::Condition,
    actual: &effinterp_proto::Condition,
    equivalent: &effinterp_proto::Condition,
) -> effinterp_proto::Condition {
    use effinterp_proto::Condition;
    match condition {
        condition if &condition == actual => equivalent.clone(),
        Condition::All { conditions } => Condition::compose(
            conditions
                .iter()
                .map(|term| if term == actual { equivalent } else { term }),
        )
        .unwrap_or(Condition::Widened),
        condition => condition,
    }
}

/// A word's exact text, including a captured substitution whose value is
/// known literally.
pub(super) fn captured_literal(word: &Word) -> Option<String> {
    match word.parts.as_slice() {
        [WordPart::Value(ResourceExpr::Literal { value })] => Some(value.clone()),
        _ => word.as_literal().map(str::to_string),
    }
}
