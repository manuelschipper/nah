//! How variable expansion reads bindings and records the provenance of their values.

use effinterp_proto::{
    BoundaryClass, BoundaryReason, CoverageLevel, Domain, Effect, Modality, Operation, Port,
    ProvenanceKind, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::flow::{BindEnd, FlowRef, FlowStage, PortBinding};
use crate::shell::lex::ShellSpan;
use crate::shell::shell_env::{ArrayValue, ShellEnv, VarEntry};
use crate::shell::{SHELL_INTERNAL_VARS, Shell, VariableExpansion};
use crate::word::{Word, WordPart};

use super::super::variable_binding::variable_narrowing::inherited_previous_directory;
use super::array_expansion::array_indexing_may_be_zsh;

impl Shell<'_> {
    /// Record the first inherited environment read and reuse its producer on
    /// later reads. Shell-internal names and bindings set on this path are skipped.
    pub(in crate::shell) fn record_environment_read(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        name: &str,
        span: ShellSpan,
    ) -> Option<FlowRef> {
        if SHELL_INTERNAL_VARS.contains(&name)
            || env.vars.get(name).is_some_and(|entry| {
                entry.script_set || entry.assigned_word(builder, &env.chain_held).is_some()
            })
        {
            return None;
        }
        if let Some(producer) = env.reads.get(name) {
            return Some(producer.clone());
        }
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
        let node = self.span_node(builder, span);
        let effect = builder.effects_len();
        let mut provenance = vec![node];
        if let Some(entry) = env.vars.get_mut(name) {
            provenance.push(variable_provenance_node(
                builder,
                self.scope,
                entry,
                &env.chain_held,
            ));
        }
        // A wrapper such as `doppler run` may have injected the name's value.
        let injection = self.nest.injected_environment_node_for(name);
        provenance.extend(injection);
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("environment.read"),
            resource: ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable {
                    name: name.to_string(),
                },
            },
            attributes: Default::default(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
        if builder.effects_len() == effect {
            return None;
        }
        builder.bind_environment_value_producers(effect as u32, &Vec::from_iter(injection));
        let stage = builder.pending_flow_stage(FlowStage {
            execution: None,
            effects: vec![effect as u32],
            bindings: vec![PortBinding {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from: BindEnd::Effect(effect as u32),
                to: BindEnd::Port(Port::Value),
            }],
            provenance: vec![node],
        });
        let producer = FlowRef {
            stage: stage as u32,
            port: Port::Value,
        };
        env.reads.insert(name.to_string(), producer.clone());
        Some(producer)
    }

    /// A variable expansion follows namerefs and retains the value's producers.
    /// A proven-unset variable still records the read.
    pub(super) fn expand_variable(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        name: &str,
        span: ShellSpan,
        lone_env: bool,
    ) -> VariableExpansion {
        let mut expansion = VariableExpansion {
            parts: Vec::new(),
            shell_file_binding: None,
            assign_nodes: Vec::new(),
            alts: Vec::new(),
            unresolved_default_override: false,
            producers: Vec::new(),
        };
        let Some(target) = env.reference_target(name) else {
            self.opaque_boundary(
                builder,
                BoundaryReason::UNRESOLVED_SOURCE,
                BoundaryClass::Unresolved,
                "cyclic or unresolved nameref expansion",
                span,
            );
            expansion.parts.push(WordPart::Unknown);
            return expansion;
        };
        let name = target.as_str();
        // A name the shell establishes is unset expands to nothing, so the
        // read it still performs carries no value into the expanded word.
        let substitutes_value = self.parameter_is_set(env, name, None, false) != Some(false);
        if let Some(producer) = self.record_environment_read(builder, env, name, span)
            && substitutes_value
        {
            expansion.producers.push(producer);
        }
        // A `cd` that resolved links set PWD to the physical directory.
        if name == "PWD" && !env.vars.contains_key(name) && env.physical_depth.is_some() {
            let use_site = [self.span_node(builder, span)];
            expansion
                .parts
                .push(match env.cwd_resource.clone().filter(|_| env.cwd_known) {
                    Some(cwd) => {
                        match crate::models::common::physical_directory(builder, &cwd, &use_site) {
                            ResourceExpr::Unresolved { .. } => WordPart::Unknown,
                            physical => WordPart::Value(physical),
                        }
                    }
                    None => WordPart::Unknown,
                });
            return expansion;
        }
        // The shell maintains PWD itself, so a tracked directory is its value.
        if name == "PWD" && !env.vars.contains_key(name) {
            if env.cwd_known
                && let Some(cwd) = env.cwd.clone()
            {
                expansion.parts.push(WordPart::Literal(cwd));
                return expansion;
            }
            if env.pwd_is_cwd {
                expansion.parts.push(match env.cwd_resource.clone() {
                    Some(cwd) if env.cwd_known => WordPart::Value(cwd),
                    _ => WordPart::Unknown,
                });
                return expansion;
            }
        }
        // A name unbound on a loop body's first pass is still a use the next
        // iteration's value can reach.
        crate::shell::observed_producers::record_loop_read(
            env.loop_reads.as_ref(),
            name,
            &env.arrays
                .get(name)
                .map_or(Vec::new(), ArrayValue::producers),
        );
        let Some(entry) = env.vars.get_mut(name) else {
            // A bare `$f` on an array names its first element, `${f[0]}`.
            match env.arrays.get(name) {
                Some(array) if array_indexing_may_be_zsh(builder, env, name) => {
                    expansion.producers.extend(array.producers());
                    expansion.parts.push(WordPart::Unknown);
                }
                Some(ArrayValue::Definite(elements)) => {
                    if let Some(element) = elements.first() {
                        expansion
                            .assign_nodes
                            .push(self.span_node(builder, element.span));
                        expansion.assign_nodes.extend(&element.assign_nodes);
                        expansion
                            .producers
                            .extend(element.producers.iter().cloned());
                        expansion.parts.extend(element.word.parts.iter().cloned());
                    }
                }
                Some(ArrayValue::Unknown { read, .. }) => {
                    expansion.producers.extend(read.iter().cloned());
                    expansion.parts.push(WordPart::Unknown);
                }
                // bash reads an associative array's bare name as its key `0`.
                Some(ArrayValue::Alternatives(_) | ArrayValue::Keyed { .. }) => {
                    let mut element = super::WordConversion::default();
                    self.expand_array_element(builder, env, name, "0", false, &mut element);
                    expansion.parts.extend(element.parts);
                    expansion.assign_nodes.extend(element.assign_nodes);
                    expansion.producers.extend(element.producers);
                }
                None => expansion.parts.push(WordPart::Env(name.to_string())),
            }
            return expansion;
        };
        // The OLDPWD the shell started with (`shell::analyze_shell`) is
        // named by a host context node of its name, which records where the
        // unknown value came from, not a value: a delete through it blocks
        // at core (`machine/outside-workspace-delete`).
        if entry.node.is_none() && inherited_previous_directory(name, entry) {
            entry.node = Some(builder.node(
                ProvenanceKind::HostContext {
                    name: "OLDPWD".into(),
                },
                &[],
            ));
        }
        expansion.unresolved_default_override = entry.unresolved_default_override;
        let observed = entry.producers_in_condition(builder, &env.chain_held);
        crate::shell::observed_producers::record_loop_read(
            env.loop_reads.as_ref(),
            name,
            &observed,
        );
        expansion.producers.extend(observed);
        expansion.assign_nodes.push(variable_provenance_node(
            builder,
            self.scope,
            entry,
            &env.chain_held,
        ));
        match (
            entry.literal_in_condition(builder, &env.chain_held),
            entry.observed_word(builder, &env.chain_held),
        ) {
            (Some(value), _) => expansion.parts.push(WordPart::Literal(value.to_string())),
            (None, Some(word)) => {
                if let Some(crate::word::ShellFile::Binding { name, single_field }) =
                    word.shell_file.as_deref()
                {
                    expansion.shell_file_binding = Some((name.clone(), *single_field));
                }
                if lone_env
                    && let [WordPart::Value(ResourceExpr::Property { base, name })] =
                        word.parts.as_slice()
                    && matches!(base.as_ref(), ResourceExpr::Parameter { name } if name == "PATH")
                {
                    expansion.alts.push(name.clone());
                }
                // A value captured from a program locator the engine does not
                // run (`PY=$(pyenv which python)`) is unknown, but the name it
                // located stays the program a use as the head runs, as the
                // substitution itself supplies it at the head.
                if lone_env
                    && matches!(
                        word.parts.as_slice(),
                        [WordPart::Unknown | WordPart::Value(_)]
                    )
                {
                    for name in entry.may.iter().filter(|name| !name.is_empty()) {
                        if !expansion.alts.contains(name) {
                            expansion.alts.push(name.clone());
                        }
                    }
                }
                if lone_env && let [WordPart::Union(alternatives)] = word.parts.as_slice() {
                    expansion.alts.extend(
                        alternatives
                            .iter()
                            .filter_map(Word::as_literal)
                            .map(str::to_string),
                    );
                }
                expansion.parts.extend(word.parts.iter().cloned());
            }
            (None, None) => {
                if lone_env {
                    expansion
                        .alts
                        .extend(entry.may.iter().filter(|s| !s.is_empty()).cloned());
                }
                if name == "HOME" && !self.nest.tracks_host_context_environment() {
                    expansion.parts.push(WordPart::Env("HOME".to_string()));
                } else {
                    expansion.parts.push(WordPart::Unknown);
                }
            }
        }
        if name == "HOME" {
            expansion.parts = self
                .home_alternatives(builder, Word::new(expansion.parts))
                .parts;
        }
        expansion
    }

    /// A changed, unknown HOME may still name the home supplied by the host.
    /// Tilde can also use the account home when HOME is unset; this does not
    /// set HOME again or change what `$HOME` expands to.
    pub(in crate::shell::eval) fn home_alternatives(
        &self,
        builder: &PlanBuilder,
        word: Word,
    ) -> Word {
        if !builder.is_host_realm()
            || word.as_literal().is_some()
            || matches!(
                crate::nest::word_resource(&word),
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { .. }
                }
            )
        {
            return word;
        }
        let home = match self.nest.account_home() {
            Some(home) => Word::literal(home),
            None if !self
                .nest
                .context
                .is_some_and(|context| context.env_unset.contains("HOME")) =>
            {
                return Word::new(vec![WordPart::Env("HOME".into())]);
            }
            None => return word,
        };
        if matches!(word.parts.as_slice(), [WordPart::Union(alternatives)] if alternatives.contains(&home))
        {
            return word;
        }
        Word::new(vec![WordPart::Union(vec![word, home])])
    }
}

/// Reuse the binding's provenance node and record its value producers for the current conditions.
pub(in crate::shell::eval) fn variable_provenance_node(
    builder: &mut PlanBuilder,
    scope: Option<ProvenanceRef>,
    entry: &mut VarEntry,
    held: &[effinterp_proto::Condition],
) -> ProvenanceRef {
    let node = *entry.node.get_or_insert_with(|| {
        let mut antecedents = scope.iter().copied().collect::<Vec<_>>();
        antecedents.extend(&entry.antecedents);
        builder.node(
            ProvenanceKind::SourceSpan {
                start: entry.span.start,
                end: entry.span.end,
            },
            &antecedents,
        )
    });
    let producers = entry.producers_in_condition(builder, held);
    builder.register_environment_value_producers(node, &producers);
    node
}
