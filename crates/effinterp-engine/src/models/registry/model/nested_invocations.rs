//! Declarative nested invocations of other commands.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_model_schema::{BehaviorDeclaration, RealmDeclaration};
use effinterp_proto::{
    Effect, ExecutionEdgeKind, ExecutionRealm, Operation, ProvenanceRef, ResourceExpr,
    ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::nest::{Transition, word_resource};
use crate::word::Word;

use super::super::invocation::ParsedInvocation;

/// Nested invocations preserve the argv tail's original provenance and require declared realm or cwd values to resolve.
pub(super) fn apply_nested_invocations(
    behavior: &BehaviorDeclaration,
    parsed: &ParsedInvocation,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) {
    for invocation in &behavior.invocations {
        if !parsed.matches_rule_condition(&invocation.when) {
            continue;
        }
        let suffix_operand = invocation
            .argv_tail
            .as_ref()
            .and_then(|name| parsed.captures.get(name))
            .and_then(|values| values.first())
            .map(|(_, word)| word);
        let suffix_matches = |suffixes: &[String]| {
            suffix_operand
                .and_then(Word::as_literal)
                .is_some_and(|literal| {
                    suffixes.iter().any(|suffix| {
                        literal
                            .get(literal.len().saturating_sub(suffix.len())..)
                            .is_some_and(|ending| ending.eq_ignore_ascii_case(suffix))
                    })
                })
        };
        if !invocation.include_suffixes.is_empty() && !suffix_matches(&invocation.include_suffixes)
            || suffix_matches(&invocation.exclude_suffixes)
        {
            continue;
        }
        let mut argv_provenance = invocation
            .argv
            .iter()
            .map(|value| {
                parsed
                    .value_source_indices(value)
                    .into_iter()
                    .flat_map(|index| ctx.argv_provenance_at(builder, index))
                    .collect()
            })
            .collect::<Vec<_>>();
        let mut words = invocation
            .argv
            .iter()
            .map(|value| parsed.evaluate_value_word(value, None))
            .collect::<Option<Vec<_>>>();
        if let (Some(words), Some(name)) = (&mut words, &invocation.argv_tail)
            && let Some(start) = parsed
                .captures
                .get(name)
                .and_then(|values| values.first())
                .map(|(index, _)| *index as usize)
        {
            words.extend(parsed.argv.iter().skip(start).cloned());
            argv_provenance.extend(ctx.argv_provenance_range(builder, start..ctx.argv.len()));
        }
        if let Some(mut words) = words
            && !words.is_empty()
        {
            if invocation.prefix_assignments {
                let mut environment = BTreeMap::new();
                let mut environment_nodes = BTreeMap::new();
                let start = words
                    .iter()
                    .take_while(|word| {
                        word.split_assignment().is_some_and(|(name, _)| {
                            !name.is_empty()
                                && name
                                    .bytes()
                                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                        })
                    })
                    .count();
                for (offset, word) in words[..start].iter().enumerate() {
                    let (name, value) = word.split_assignment().unwrap();
                    let tail = invocation.argv_tail.as_ref().unwrap();
                    let index = parsed.captures[tail][0].0 + offset as u32;
                    let arg = crate::models::common::arg_node(builder, ctx, index);
                    environment.insert(name.to_string(), Some(word_resource(&value)));
                    environment_nodes.insert(name.to_string(), arg);
                    builder.effect(Effect {
                        request_assurance: effinterp_proto::RequestAssurance::Conservative,
                        id: Default::default(),
                        operation: Operation::new("environment.write"),
                        resource: ResourceExpr::Concrete {
                            identity: ResourceIdentity::EnvironmentVariable {
                                name: name.to_string(),
                            },
                        },
                        attributes: BTreeMap::new(),
                        modality: effinterp_proto::Modality::May,
                        realm: ExecutionRealm::Host,
                        condition: None,
                        execution: effinterp_proto::ExecutionNodeRef(0),
                        provenance: vec![model_node, arg],
                    });
                }
                if start < words.len() {
                    let child = &words[start..];
                    ctx.nest.nest(
                        builder,
                        Transition::exec(child.iter().map(word_resource).collect(), child.to_vec())
                            .exec_cwd(ctx.runtime_cwd)
                            .cwd(ctx.cwd_resource(), ctx.cwd_node)
                            .runtime_cwd(ctx.runtime_cwd)
                            .stdin(ctx.stdin)
                            .argv_provenance(Some(&argv_provenance[start..]))
                            .kind(ExecutionEdgeKind::ToolModel)
                            .environment(environment, environment_nodes, BTreeSet::new()),
                        &[model_node],
                        ctx.depth,
                    );
                }
                continue;
            }
            if invocation.realm.is_none() && invocation.cwd.is_none() {
                let mut provenance = vec![model_node];
                // A package launcher runs code from each package it
                // installs: its `--package` values, or else the operand.
                if ctx
                    .model_stack
                    .last()
                    .is_some_and(|model| crate::PACKAGE_LAUNCH_MODELS.contains(model))
                {
                    let packages = parsed.values(&["--package".into(), "-p".into()]);
                    let specs = if packages.is_empty() {
                        vec![&words[0]]
                    } else {
                        packages.iter().map(|(_, package)| package).collect()
                    };
                    for spec in specs.into_iter().filter_map(Word::as_literal) {
                        if crate::models::pkgmgr::remote_package_spec(spec) {
                            crate::models::pkgmgr::remote_package_execution(
                                builder, model_node, spec,
                            );
                        }
                    }
                }
                // Without `--package` (or its `-p` alias), a package
                // launcher infers the binary from its package operand, the
                // child's argv[0]; with it, that word is an explicit
                // command. A versioned spec runs a named binary only for a
                // reviewed package; any other spec runs a binary Nah
                // cannot name.
                if ctx
                    .model_stack
                    .last()
                    .is_some_and(|model| crate::PACKAGE_LAUNCH_MODELS.contains(model))
                    && !parsed
                        .flags
                        .iter()
                        .any(|flag| matches!(flag.name.as_str(), "--package" | "-p"))
                {
                    provenance.push(builder.node(
                        effinterp_proto::ProvenanceKind::ModelApplication {
                            model: crate::PACKAGE_BINARY_INFERENCE_MODEL.to_string(),
                        },
                        &[model_node],
                    ));
                    use crate::models::pkgmgr::PackageBinary;
                    match words[0]
                        .as_literal()
                        .map(crate::models::pkgmgr::package_operand_binary)
                    {
                        Some(PackageBinary::Named(name)) => {
                            words[0] = Word::literal(name);
                        }
                        Some(PackageBinary::Unestablished) => {
                            crate::models::pkgmgr::unestablished_package_child(
                                builder,
                                ctx,
                                &words,
                                &argv_provenance,
                                &provenance,
                            );
                            continue;
                        }
                        Some(PackageBinary::AsSpelled) | None => {}
                    }
                }
                ctx.nest_exec(
                    builder,
                    &words,
                    ctx.runtime_cwd,
                    Some(argv_provenance.as_slice()),
                    &provenance,
                );
                continue;
            }
            let realm = match &invocation.realm {
                Some(realm) => match parsed.evaluate_nested_invocation_realm(realm) {
                    Some(realm) => Some(realm),
                    None => continue,
                },
                None => None,
            };
            let cwd = match &invocation.cwd {
                Some(value) => match parsed.evaluate_value_word(value, None) {
                    Some(word) => Some(word),
                    None => continue,
                },
                None => None,
            };
            let first_index = invocation
                .argv
                .iter()
                .flat_map(|value| parsed.value_source_indices(value))
                .next()
                .or_else(|| {
                    invocation
                        .argv_tail
                        .as_ref()
                        .and_then(|name| parsed.captures.get(name))
                        .and_then(|values| values.first())
                        .map(|(index, _)| *index as usize)
                });
            let mut provenance = vec![model_node];
            if let Some(index) = first_index {
                provenance.push(crate::models::common::arg_node(builder, ctx, index as u32));
            }
            let cwd_index = invocation
                .cwd
                .as_ref()
                .and_then(|value| parsed.value_source_indices(value).first().copied())
                .unwrap_or(0) as u32;
            let mut cwd_node = None;
            if ctx.tracks_host_context_environment() {
                if let Some(realm) = &invocation.realm {
                    for value in realm.values() {
                        for index in parsed.value_source_indices(value) {
                            provenance.push(crate::models::common::arg_node(
                                builder,
                                ctx,
                                index as u32,
                            ));
                        }
                    }
                }
                if let Some(word) = &cwd {
                    cwd_node = Some(crate::models::common::fs_arg_node(
                        builder, ctx, cwd_index, word,
                    ));
                    provenance.extend(cwd_node);
                }
            }
            // A realm is a container: `kubectl exec` attaches its stdin to
            // the command only under `-i`/`--stdin`.
            let stdin_attached = parsed.has(&["-i".to_string(), "--stdin".to_string()]);
            match (realm, cwd.as_ref()) {
                (Some(realm), Some(cwd)) => {
                    let cwd: Option<&Word> = Some(cwd);
                    ctx.nest.nest(
                        builder,
                        crate::models::container::container_stdin(
                            Transition::exec(
                                words.iter().map(word_resource).collect(),
                                words.to_vec(),
                            )
                            .exec_cwd(cwd.and_then(Word::as_literal))
                            .cwd(
                                cwd.map(|cwd| crate::paths::resolve_fs_word(cwd, None)),
                                cwd_node,
                            ),
                            builder,
                            ctx,
                            model_node,
                            stdin_attached,
                        )
                        .runtime_cwd(ctx.nest.current_runtime_cwd().as_deref())
                        .argv_provenance(Some(argv_provenance.as_slice()))
                        .kind(ExecutionEdgeKind::ContainerRealm)
                        .realm(realm)
                        .mounts(vec![]),
                        &provenance,
                        ctx.depth,
                    );
                }
                (Some(realm), None) => ctx.nest.nest(
                    builder,
                    crate::models::container::container_stdin(
                        Transition::exec(words.iter().map(word_resource).collect(), words.to_vec()),
                        builder,
                        ctx,
                        model_node,
                        stdin_attached,
                    )
                    .runtime_cwd(ctx.nest.current_runtime_cwd().as_deref())
                    .argv_provenance(Some(argv_provenance.as_slice()))
                    .kind(ExecutionEdgeKind::ContainerRealm)
                    .realm(realm),
                    &provenance,
                    ctx.depth,
                ),
                (None, Some(cwd)) => {
                    let cwd: Option<(u32, &Word)> = Some((cwd_index, cwd));
                    let (cwd, cwd_resource, runtime_cwd, cwd_node) = ctx.command_cwd(builder, cwd);
                    ctx.nest.nest(
                        builder,
                        Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                            .exec_cwd(cwd.as_deref())
                            .cwd(cwd_resource, cwd_node)
                            .stdin(ctx.stdin)
                            .runtime_cwd(runtime_cwd.as_deref())
                            .argv_provenance(Some(argv_provenance.as_slice()))
                            .kind(ExecutionEdgeKind::ToolModel),
                        &provenance,
                        ctx.depth,
                    );
                }
                (None, None) => unreachable!(),
            }
        }
    }
}

impl ParsedInvocation {
    fn evaluate_nested_invocation_realm(
        &self,
        declaration: &RealmDeclaration,
    ) -> Option<ExecutionRealm> {
        let raw = |value| {
            self.evaluate_value_word(value, None)
                .map(|word| word.render_raw())
        };
        Some(match declaration {
            RealmDeclaration::Container { runtime, name } => ExecutionRealm::Container {
                runtime: raw(runtime)?,
                name: raw(name)?,
            },
            RealmDeclaration::Kubernetes {
                namespace,
                pod,
                container,
            } => ExecutionRealm::Kubernetes {
                namespace: namespace.as_ref().and_then(raw),
                pod: raw(pod)?,
                container: container.as_ref().and_then(raw),
            },
            RealmDeclaration::Remote { endpoint } => ExecutionRealm::Remote {
                endpoint: raw(endpoint)?,
            },
        })
    }
}
