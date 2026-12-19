//! Effect rules lower their arguments into plan effects and resource provenance.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_model_schema::{
    ArchiveProjectInput, AttributeDeclaration, BehaviorDeclaration, EffectSourceDeclaration,
    NestedSourceFrom, OperandKind, OperandSelection, ResourceDeclaration, ValueDeclaration,
};
use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, Domain, Effect, ObservationOutcome,
    ObservationQuery, Operation, PathKind, ProvenanceKind, ProvenanceRef, ResourceExpr,
    ResourceIdentity,
};

use crate::builder::{DirectoryCreation, PlanBuilder};
use crate::models::InvocationCtx;
use crate::word::Word;

use super::super::invocation::ParsedInvocation;
use super::super::invocation::invocation_provenance::value_environment_provenance_names;
use super::super::invocation::resource_evaluation::resource_declaration_values;
use super::super::validate::{behavior_domains, resource_family, resource_uses_ambient_cwd};
use super::declared_transfers::EmittedEffect;

/// Effect rules retain each operand's index for transfer pairing and report when a lookup names nothing.
pub(super) fn apply_effect_rules(
    behavior: &BehaviorDeclaration,
    parsed: &ParsedInvocation,
    suppress_extra_operands: bool,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) -> (bool, Vec<EmittedEffect>) {
    // An operand whose lookup the host shows must fail names nothing, which
    // is a reviewed outcome rather than a form without behavior.
    let mut names_nothing = false;
    // A declared exact request is the one argv states only when the form read
    // every operand: an operand it leaves unsupported may change the request.
    // An option the model does not know leaves the request the known words
    // state; whether the command refuses it or reads it as a preview is a
    // claim the model cannot establish, so it never lowers the request. A
    // cloud request's words are names and options, never patterns, so any
    // unresolved word there, such as `$EXTRA`, may also be an option.
    let unsupported_arguments = behavior.unsupported.as_ref().is_some_and(|unsupported| {
        unsupported.extra_operands && !suppress_extra_operands && !parsed.operands.is_empty()
    });
    let request_assurance = |declared, resource: &ResourceDeclaration| {
        if !unsupported_arguments
            && (!matches!(resource, ResourceDeclaration::Cloud { .. })
                || ctx.argv.iter().all(|word| word.as_literal().is_some()))
        {
            declared
        } else {
            effinterp_proto::RequestAssurance::Conservative
        }
    };
    let mut selectors: BTreeMap<Vec<String>, BTreeSet<String>> = BTreeMap::new();
    for rule in &behavior.effects {
        for selector in &rule.when.flag_value_equals {
            selectors
                .entry(selector.flags.clone())
                .or_default()
                .insert(selector.value.clone());
        }
        for selector in &rule.when.flag_value_in {
            selectors
                .entry(selector.flags.clone())
                .or_default()
                .extend(selector.allowed_literals.iter().cloned());
        }
    }
    for (flags, allowed) in selectors {
        if let Some(value) = parsed.value(&flags)
            && !value
                .as_literal()
                .is_some_and(|value| allowed.contains(value))
        {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: if value.as_literal().is_some() {
                    BoundaryClass::Unmodeled
                } else {
                    BoundaryClass::Unresolved
                },
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: behavior_domains(behavior)
                    .into_iter()
                    .map(Domain::new)
                    .collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some(format!("unreviewed flag value for {}", flags.join(", "))),
            });
        }
    }
    // Which operand produced which emitted effect, so a declared transfer can
    // pair its endpoints without inspecting resources after the fact.
    let mut emitted: Vec<EmittedEffect> = Vec::new();
    for rule in &behavior.effects {
        if !parsed.matches_rule_condition(&rule.when) {
            continue;
        }
        for (index, operand) in parsed.select_effect_sources(&rule.source) {
            // Requirement URLs (including file: and VCS schemes) are not cwd paths.
            if matches!(
                rule.source,
                EffectSourceDeclaration::FlagRequirementPaths { .. }
            ) && operand
                .literal_prefix()
                .split_once(':')
                .is_some_and(|(scheme, _)| {
                    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                        && scheme
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                })
            {
                let arg = crate::models::common::arg_node(builder, ctx, index);
                builder.boundary(Boundary {
                    reason: BoundaryReason::UNSUPPORTED_SOURCE,
                    class: BoundaryClass::Unmodeled,
                    scope: effinterp_proto::BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("filesystem"), Domain::new("network")],
                    provenance: vec![arg, model_node],
                    limit: None,
                    detail: Some(format!(
                        "requirement URL source is not modeled: {}",
                        operand.render_raw()
                    )),
                });
                continue;
            }
            if operand
                .as_literal()
                .is_some_and(|literal| rule.skip_literals.iter().any(|skip| skip == literal))
            {
                continue;
            }
            let literal_suffix_matches = |suffixes: &[String]| {
                operand.as_literal().is_some_and(|literal| {
                    suffixes.iter().any(|suffix| {
                        literal
                            .get(literal.len().saturating_sub(suffix.len())..)
                            .is_some_and(|ending| ending.eq_ignore_ascii_case(suffix))
                    })
                })
            };
            if !rule.include_suffixes.is_empty()
                && operand.as_literal().is_some()
                && !literal_suffix_matches(&rule.include_suffixes)
                || literal_suffix_matches(&rule.exclude_suffixes)
            {
                continue;
            }
            if (!rule.include_literals.is_empty() || !rule.include_prefixes.is_empty())
                && !operand.as_literal().is_some_and(|literal| {
                    rule.include_literals.iter().any(|token| token == literal)
                        || rule
                            .include_prefixes
                            .iter()
                            .any(|prefix| literal.starts_with(prefix.as_str()))
                })
            {
                continue;
            }
            if let Some(expected) = rule.operand_kind {
                match operand.as_literal().and_then(classify_path_or_url) {
                    Some(actual) if actual == expected => {}
                    Some(_) => continue,
                    None => {
                        let arg = crate::models::common::arg_node(builder, ctx, index);
                        builder.boundary(Boundary {
                            reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                            class: if operand.as_literal().is_some() {
                                BoundaryClass::Unmodeled
                            } else {
                                BoundaryClass::Unresolved
                            },
                            scope: effinterp_proto::BoundaryScope::Invocation,
                            affected_resource: None,
                            callee: None,
                            domains: rule
                                .emit
                                .iter()
                                .map(|effect| {
                                    Domain::new(
                                        Operation::new(effect.operation.clone())
                                            .domain()
                                            .to_string(),
                                    )
                                })
                                .collect::<BTreeSet<_>>()
                                .into_iter()
                                .collect(),
                            provenance: vec![model_node, arg],
                            limit: None,
                            detail: Some(
                                "unsupported URL scheme or dynamic path/URL operand".into(),
                            ),
                        });
                        continue;
                    }
                }
            }
            for declaration in &rule.emit {
                // An empty pathname names no file; the command fails on it
                // with ENOENT instead of acting on its cwd.
                let nonempty;
                let operand = if matches!(
                    declaration.resource,
                    ResourceDeclaration::Filesystem {
                        path: ValueDeclaration::Current
                    }
                ) {
                    let Some(path) = operand.nonempty() else {
                        continue;
                    };
                    nonempty = path;
                    nonempty.as_ref()
                } else {
                    &operand
                };
                // Delegated module models share their interpreter's execution sink.
                if declaration.operation == "process.code_execution"
                    && (0..builder.effects_len()).rev().any(|index| {
                        builder.effect_operation(index) == Some("process.code_execution")
                            && builder.effect_execution_command(index)
                                != ctx
                                    .argv
                                    .first()
                                    .and_then(Word::as_literal)
                                    .and_then(|command| command.rsplit('/').next())
                            && builder.effect_execution(index) == Some(builder.current_execution())
                    })
                {
                    continue;
                }
                let code_execution = declaration.operation == "process.code_execution";
                let mut resource = if code_execution {
                    crate::models::common::code_execution_resource(ctx)
                } else {
                    parsed.evaluate_resource(
                        &declaration.resource,
                        operand,
                        ctx.cwd_resource(),
                        ctx.nest.path_platform,
                    )
                };
                if let Some(input) = declaration.archive_project_input {
                    match input {
                        ArchiveProjectInput::File => crate::models::build::unread_project_input(
                            builder, ctx, model_node, index, resource,
                        ),
                        ArchiveProjectInput::PythonProject => {
                            if let Some(requirement) = operand.as_literal() {
                                crate::models::pkgmgr::local_python_project_inputs(
                                    builder,
                                    ctx,
                                    model_node,
                                    index,
                                    requirement,
                                );
                            }
                        }
                    }
                    continue;
                }
                let directory_form = matches!(
                    declaration.operation.as_str(),
                    "filesystem.write" | "filesystem.create"
                ) && matches!(
                    rule.source,
                    EffectSourceDeclaration::Operands {
                        selection: OperandSelection::LastIfMultiple,
                    }
                ) && matches!(
                    &declaration.resource,
                    ResourceDeclaration::Filesystem {
                        path: ValueDeclaration::Current
                    }
                ) && !parsed
                    .has(&["-T".into(), "--no-target-directory".into()])
                    && behavior
                        .effects
                        .iter()
                        .flat_map(|rule| &rule.emit)
                        .any(|effect| {
                            effect.operation == declaration.operation
                                && matches!(
                                    &effect.resource,
                                    ResourceDeclaration::InDirectory {
                                        entry: ValueDeclaration::Current,
                                        ..
                                    }
                                )
                        });
                let trailing_slash = operand.as_literal().is_some_and(|path| path.ends_with('/'));
                // A declared file copy with an explicit directory already
                // reports its destination as the entry itself.
                let directory_copy = directory_form
                    && trailing_slash
                    && declaration.operation == "filesystem.write"
                    && matches!(parsed.operands.as_slice(), [(_, source), _] if source.as_literal().is_some())
                    && behavior.transfers.iter().any(|transfer| {
                        transfer.source.operation == "filesystem.read"
                            && transfer.destination.operation == declaration.operation
                            && parsed.matches_rule_condition(&transfer.when)
                    });
                let mut attributes =
                    parsed.evaluate_effect_attributes(&declaration.attributes, operand);
                // A trailing slash requires directory traversal through the
                // final component even when the transfer otherwise preserves
                // symbolic links, as in `rsync -a source-link/ destination`.
                if declaration.operation == "filesystem.read" && trailing_slash {
                    attributes.insert("follow_final_link".into(), AttrValue::Bool(true));
                }
                // Download models declare the output directory by its
                // invocation spelling; only a concrete, resolved directory
                // is evidence for an unnamed download's byte flow.
                if let Some(AttrValue::String(directory)) =
                    attributes.remove(effinterp_proto::UNNAMED_DOWNLOAD_DIRECTORY)
                {
                    let recursive = attributes.remove(effinterp_proto::UNNAMED_DOWNLOAD_RECURSIVE)
                        == Some(AttrValue::Bool(true));
                    // A literal asset-name selector (as opposed to a glob)
                    // names its output despite the directory-valued default.
                    let literal_selection =
                        matches!(&declaration.resource, ResourceDeclaration::Pattern { .. })
                            && match &resource {
                                ResourceExpr::Concrete {
                                    identity: ResourceIdentity::FsPath { .. },
                                } => true,
                                ResourceExpr::Pattern {
                                    pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
                                } => !glob.contains(['*', '?', '[', '\\']),
                                _ => false,
                            };
                    if !literal_selection {
                        attributes.extend(crate::models::common::unnamed_download_attrs(
                            builder,
                            ctx,
                            Some(&Word::literal(directory)),
                            recursive,
                        ));
                    }
                }
                // The archive observer takes an absolute local input. A
                // declarative extractor names it by its effective operand.
                let archive_key = crate::models::common::EXTRACTS_ARCHIVE;
                if let Some(AttrValue::String(path)) = attributes.remove(archive_key)
                    && !matches!(path.as_str(), "-" | "")
                    && attributes.get("archive_path_rewrites_unknown")
                        != Some(&AttrValue::Bool(true))
                    && let Some(path) = crate::models::common::concrete_fs_path(
                        &ctx.resolve_fs_word(&Word::literal(path)),
                    )
                {
                    attributes.insert(archive_key.into(), AttrValue::String(path));
                }
                if attributes.remove("archive_absolute_windows") == Some(AttrValue::Bool(true))
                    && ctx.nest.path_platform == effinterp_proto::PathPlatform::Windows
                {
                    attributes.insert(
                        crate::models::common::ARCHIVE_PATH_MODE.into(),
                        AttrValue::String("absolute".into()),
                    );
                }
                // A recursive cp taking "." merges the source directory's
                // entries into the destination instead of placing a new
                // entry named after the source directory.
                if declaration.operation == "filesystem.read"
                    && attributes.get("recursive") == Some(&AttrValue::Bool(true))
                    && ctx.argv.first().and_then(|word| {
                        crate::exec::dispatch_program_name(word, ctx.os_dialect(builder))
                    }) == Some("cp")
                    && operand.as_literal().map(crate::models::args::basename) == Some(".")
                {
                    attributes.insert("copies_source_contents".into(), AttrValue::Bool(true));
                }
                // A rule anchored to argv[0] states the runner's stored
                // program, not an interpreter input file we failed to read.
                let file_code_without_boundary = declaration.operation == "process.code_execution"
                    && !matches!(rule.source, EffectSourceDeclaration::Argument { index: 0 })
                    && matches!(
                        attributes.get("source"),
                        Some(AttrValue::String(source)) if source == "file"
                    )
                    && !behavior.nested_source.iter().any(|source| {
                        matches!(source.from, NestedSourceFrom::Positional { .. })
                            && parsed.matches_rule_condition(&source.when)
                    })
                    && !behavior.boundaries.iter().any(|boundary| {
                        boundary.reason == "dynamic_source"
                            && parsed.matches_rule_condition(&boundary.when)
                    });
                let filesystem_resource = resource_family(&declaration.resource)
                    .and_then(|family| family.domain())
                    == Some("filesystem");
                let arg = if filesystem_resource {
                    crate::models::common::fs_arg_node(builder, ctx, index, operand)
                } else {
                    crate::models::common::arg_node(builder, ctx, index)
                };
                let mut provenance = vec![arg];
                // A cloud resource of a known kind whose name the
                // arguments do not state.
                if matches!(
                    &resource,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::CloudResource { id: None, .. }
                    }
                ) {
                    builder.boundary(Boundary {
                        reason: BoundaryReason::PARTIAL_ANALYSIS,
                        class: BoundaryClass::Unresolved,
                        scope: effinterp_proto::BoundaryScope::Invocation,
                        affected_resource: None,
                        callee: None,
                        domains: vec![Domain::new("cloud")],
                        provenance: vec![arg, model_node],
                        limit: None,
                        detail: Some(
                            "the cloud resource name is not stated in the arguments".into(),
                        ),
                    });
                }
                if filesystem_resource
                    && matches!(
                        declaration.resource,
                        ResourceDeclaration::Filesystem {
                            path: ValueDeclaration::Current
                        }
                    )
                    && !crate::models::common::follow_operand_links(
                        builder,
                        ctx,
                        &declaration.operation,
                        operand,
                        &mut resource,
                        &[arg, model_node],
                    )
                {
                    names_nothing = true;
                    continue;
                }
                if directory_copy
                    && let ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } = &resource
                {
                    resource = crate::models::fsutils::dest_in_dir(
                        &Word::literal(path),
                        &parsed.operands[0].1,
                        None,
                        ctx.nest.path_platform,
                    );
                }
                // Keep the folder-level transfer for policy, and record that
                // the transfer writes inside the folder. Where the operands
                // give the entries' names, only those can change.
                let destination = resource.clone();
                let destination_directory = match &resource {
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } if directory_form && !directory_copy && operand.as_literal().is_some() => {
                        if trailing_slash {
                            DestinationDirectory::Directory
                        } else {
                            observed_directory(
                                builder,
                                ctx,
                                path,
                                // `ln -n` treats a link to a directory as the
                                // file to replace, not as the directory to
                                // link into.
                                !(declaration.operation == "filesystem.create"
                                    && parsed.has(&["-n".into(), "--no-dereference".into()])),
                                &[arg, model_node],
                            )
                        }
                    }
                    _ => DestinationDirectory::NotDirectory,
                };
                let directory_placement =
                    destination_directory != DestinationDirectory::NotDirectory;
                let placed_entries = if directory_placement
                    && let Some((_, sources)) = parsed.operands.split_last()
                    && !sources.is_empty()
                    && sources
                        .iter()
                        .all(|(_, source)| source.as_literal().is_some())
                    // Backup options can change an additional name.
                    && !parsed.has(&["-b".into(), "--backup".into()])
                    && !parsed.has_value(&["-S".into(), "--suffix".into()])
                    && let ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } = &resource
                    && builder.budget().try_charge_bytes(
                        sources.iter().map(|(_, source)| {
                            (path.len() + source.as_literal().unwrap().len()) as u64
                                + crate::limits::NODE_BYTES
                        }).sum(),
                    ) {
                    let directory = Word::literal(path);
                    sources
                        .iter()
                        .map(|(_, source)| {
                            // BSD cp can copy the contents of SOURCE/ into the folder.
                            let source = source.as_literal().unwrap();
                            let source = if attributes.contains_key("recursive") {
                                source
                            } else {
                                source.trim_end_matches('/')
                            };
                            crate::models::fsutils::dest_in_dir(
                                &directory,
                                &Word::literal(source),
                                None,
                                ctx.nest.path_platform,
                            )
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                // A link creates the child entry itself. Record that entry
                // so its creation does not invalidate the directory topology.
                if declaration.operation == "filesystem.create"
                    && let [entry] = placed_entries.as_slice()
                {
                    resource = entry.clone();
                }
                if matches!(&resource, ResourceExpr::Concrete { identity } if identity.scope().is_some())
                {
                    crate::models::resource_scope_options::resolve_scope_environment(
                        builder,
                        ctx,
                        &mut provenance,
                        &mut resource,
                    );
                }
                // A code execution's resource is the running process itself, not
                // the declared resource, so the declared operand positions say
                // nothing about it: its provenance stays the code operand alone,
                // which is what pairs it with the read of that same operand.
                if !code_execution
                    && (ctx.tracks_host_context_environment()
                        || matches!(&resource, ResourceExpr::Concrete { identity } if identity.scope().is_some()))
                {
                    let resource_source_indices =
                        parsed.resource_source_indices(&declaration.resource, index as usize);
                    provenance.extend(
                        resource_source_indices
                            .iter()
                            .copied()
                            .filter(|source_index| *source_index != index as usize)
                            .map(|source_index| {
                                if filesystem_resource {
                                    crate::models::common::fs_arg_node(
                                        builder,
                                        ctx,
                                        source_index as u32,
                                        &ctx.argv[source_index],
                                    )
                                } else {
                                    crate::models::common::arg_node(
                                        builder,
                                        ctx,
                                        source_index as u32,
                                    )
                                }
                            }),
                    );
                    provenance.extend(
                        parsed
                            .attribute_source_indices(&declaration.attributes, index as usize)
                            .into_iter()
                            .filter(|source_index| {
                                *source_index != index as usize
                                    && !resource_source_indices.contains(source_index)
                            })
                            .map(|source_index| {
                                crate::models::common::arg_node(builder, ctx, source_index as u32)
                            }),
                    );
                    if resource_uses_ambient_cwd(&declaration.resource) {
                        provenance.extend(ctx.cwd_node);
                    }
                }
                if ctx.tracks_host_context_environment() {
                    for name in resource_declaration_values(&declaration.resource)
                        .into_iter()
                        .chain(declaration.attributes.values().filter_map(|attribute| {
                            match attribute {
                                AttributeDeclaration::Value { value } => Some(value),
                                _ => None,
                            }
                        }))
                        .flat_map(value_environment_provenance_names)
                        .collect::<BTreeSet<_>>()
                    {
                        provenance.extend(ctx.nest.current_environment_node(name));
                    }
                }
                provenance.push(model_node);
                let resources = match &declaration.resource {
                    ResourceDeclaration::Filesystem {
                        path: ValueDeclaration::Current,
                    } if declaration.operation == "filesystem.read" => match resource {
                        ResourceExpr::Union { alternatives } => alternatives,
                        resource => vec![resource],
                    },
                    ResourceDeclaration::Filesystem {
                        path: ValueDeclaration::Current,
                    } => crate::paths::separate_word_path_union(
                        resource,
                        operand,
                        declaration.operation == "filesystem.delete",
                    ),
                    _ => vec![resource],
                };
                for resource in resources {
                    // A path operand spelled from an unknown working
                    // directory keeps that spelling, as every model's does.
                    let attributes = if filesystem_resource
                        && matches!(
                            declaration.resource,
                            ResourceDeclaration::Filesystem {
                                path: ValueDeclaration::Current
                            }
                        ) {
                        crate::models::common::with_operand_cwd_spelling(
                            builder,
                            ctx,
                            operand,
                            &resource,
                            attributes.clone(),
                        )
                    } else {
                        attributes.clone()
                    };
                    let slot = builder.effect(Effect {
                        request_assurance: request_assurance(
                            declaration.request_assurance,
                            &declaration.resource,
                        ),
                        id: Default::default(),
                        operation: Operation::new(declaration.operation.clone()),
                        resource,
                        attributes,
                        modality: declaration.modality,
                        realm: effinterp_proto::ExecutionRealm::Host,
                        condition: None,
                        execution: effinterp_proto::ExecutionNodeRef(0),
                        provenance: provenance.clone(),
                    });
                    if let Some(slot) = slot {
                        if directory_placement {
                            builder.note_directory_placement(
                                slot,
                                &placed_entries,
                                destination_directory == DestinationDirectory::Directory,
                            );
                        }
                        // Where the destination only may be a directory, a
                        // link placed inside it stands at the destination's
                        // own name in the alternative where it is none.
                        if destination_directory == DestinationDirectory::MaybeDirectory
                            && declaration.operation == "filesystem.create"
                            && let [_] = placed_entries.as_slice()
                        {
                            builder.note_uncertain_link_landing(slot as usize, destination.clone());
                        }
                        // A temporary name is one no file held: the
                        // create cannot reach an existing file.
                        if declaration.operation == "filesystem.create"
                            && matches!(
                                &declaration.resource,
                                ResourceDeclaration::InDirectory {
                                    entry: ValueDeclaration::TemporaryName { .. },
                                    ..
                                }
                            )
                        {
                            builder.note_fresh_create(slot);
                        }
                        emitted.push(EmittedEffect {
                            operation: declaration.operation.clone(),
                            operand: index,
                            slot,
                        });
                    }
                }
                if file_code_without_boundary {
                    crate::models::common::dynamic_source(
                        builder,
                        model_node,
                        "interpreter file source is not recoverable",
                    );
                }
            }
        }
    }
    (names_nothing, emitted)
}

/// Whether a copy, move or link destination is a directory the operation
/// puts its entry into ([`observed_directory`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DestinationDirectory {
    Directory,
    /// A directory only in some alternatives of the call: one an earlier
    /// step that may not have run made, where the host shows nothing.
    MaybeDirectory,
    NotDirectory,
}

/// Whether the destination `path` is a directory the operation puts its
/// entry into, as the host shows it or as this call left it. A link to a
/// directory counts when `follows_link`: `cp`, `mv` and `ln` resolve the
/// destination before they test it (GNU and BSD alike), unless `ln -n` asks
/// them not to. A name this call changed is answered from the change: a
/// directory `mkdir` made (`Budget::observe_created_directory`), only maybe
/// where that `mkdir` may not have run before this step, or a link it
/// surely made before this step to a directory the host shows
/// (`PlanBuilder::surely_created_link_target`).
fn observed_directory(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    path: &str,
    follows_link: bool,
    use_site: &[ProvenanceRef],
) -> DestinationDirectory {
    if !path.starts_with('/') || builder.budget().observations.is_none() {
        return DestinationDirectory::NotDirectory;
    }
    let observed_path = if builder.is_host_realm() {
        path.to_string()
    } else {
        let Some(host_path) = ctx.nest.mounted_host_path(builder, path) else {
            return DestinationDirectory::NotDirectory;
        };
        host_path
    };
    let mut query = observed_path.clone();
    let mut made_directory = DirectoryCreation::None;
    let outcome = if let Some(initial) = builder
        .budget()
        .observe_mapped_created_directory(path, &observed_path)
    {
        // The walk's filesystem record holds every arm's work; a creation
        // in an arm this command never runs with made nothing it finds, so
        // the host's own fact stands.
        made_directory = builder
            .directory_creation_before_current_use(path)
            .unwrap_or(DirectoryCreation::Surely);
        initial
    } else {
        if follows_link && let Some(target) = builder.surely_created_link_target(path) {
            query = target;
        }
        // A file the plan wrote is not what the host shows there.
        if !matches!(
            builder.written_executable_source(&query, |entry, path| {
                ctx.nest.source_mutation_may_alias(entry, path)
            }),
            crate::builder::WrittenSource::Host
        ) {
            return DestinationDirectory::NotDirectory;
        }
        builder.budget().observe_mapped_path(path, &query)
    };
    let directory = match &outcome {
        ObservationOutcome::Path(fact) => match (fact.kind, &fact.followed) {
            (PathKind::Directory, _) => DestinationDirectory::Directory,
            (PathKind::Missing, _) => match made_directory {
                DirectoryCreation::Surely => DestinationDirectory::Directory,
                DirectoryCreation::Maybe => DestinationDirectory::MaybeDirectory,
                DirectoryCreation::None => DestinationDirectory::NotDirectory,
            },
            (PathKind::Symlink, effinterp_proto::Fact::Known(target))
                if follows_link
                    && target.kind == effinterp_proto::Fact::Known(PathKind::Directory) =>
            {
                DestinationDirectory::Directory
            }
            _ => DestinationDirectory::NotDirectory,
        },
        _ => DestinationDirectory::NotDirectory,
    };
    if directory == DestinationDirectory::NotDirectory {
        return directory;
    }
    builder.node(
        ProvenanceKind::HostObservation {
            query: ObservationQuery::Path { path: query },
            outcome,
        },
        use_site,
    );
    directory
}

fn classify_path_or_url(operand: &str) -> Option<OperandKind> {
    let scheme = operand
        .split_once(':')
        .map(|(scheme, _)| scheme)
        .filter(|scheme| {
            scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        });
    match scheme {
        None => Some(OperandKind::LocalPath),
        Some(scheme)
            if ["http", "https", "ftp"]
                .iter()
                .any(|known| scheme.eq_ignore_ascii_case(known)) =>
        {
            Some(OperandKind::NetworkUrl)
        }
        Some(_) => None,
    }
}
