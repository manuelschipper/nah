//! Apply one argv reading and report what its selected behaviors leave unmodeled.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_model_schema::{AttributeDeclaration, BehaviorDeclaration, BindingEndDeclaration};
use effinterp_proto::{Boundary, BoundaryClass, BoundaryReason, Domain, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_pflag};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

use super::super::invocation::ParsedInvocation;
use super::super::validate::{behavior_domains, command_domains};
use super::DeclarativeCommandModel;
use super::declared_transfers::record_declared_transfers;
use super::effect_rules::apply_effect_rules;
use super::nested_invocations::apply_nested_invocations;
use super::nested_source::apply_nested_source;
use super::option_scopes::OptionDialect;
use crate::models::stream_decode::names_copied_file_on_disk;

impl DeclarativeCommandModel {
    /// Apply one reading of argv, leaving out the operands at `covered`
    /// positions, which an earlier reading already acted on. Returns whether
    /// this reading recognized an unlisted help or version request.
    pub(super) fn apply_argv_reading(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        dialect: OptionDialect,
        covered: &BTreeSet<u32>,
    ) -> bool {
        let first_effect = builder.effects_len();
        let first_boundary = builder.boundaries_len();
        let mut parsed = self
            .parsed_for_dialect(ctx.argv, true, dialect)
            .with_invocation_environment(ctx, builder.is_host_realm());
        if self.id == "coreutils/rm@v1" && dialect.short_only {
            Self::refine_apple_rm_prompt(builder, ctx, model_node, &mut parsed);
        }
        let root_switches: &[&str] = match self.id {
            "p18b/containers/helm@v1" | "kubernetes/kubectl@v1" => &["--help", "-h"],
            "p18b/containers/nerdctl@v1" => &["--help", "-h", "--version", "-v"],
            _ => &[],
        };
        if !root_switches.is_empty() {
            let end = parsed
                .operands
                .first()
                .map_or(ctx.argv.len(), |(index, _)| *index as usize);
            let mut root = scan_pflag(
                &ctx.argv[..end],
                &FlagSpec {
                    allow_abbreviation: false,
                    value_flags: &[],
                    known_flags: root_switches,
                },
            );
            // A detached option missing from the declaration may take a
            // help-looking value. Only project established option slots.
            root.flags.retain(|flag| {
                parsed
                    .unknown_flags
                    .iter()
                    .any(|(index, _)| *index == flag.index)
                    && !root.unknown_flags.iter().any(|(index, _)| {
                        *index + 1 == flag.index
                            && !ctx.argv[*index as usize].literal_prefix().contains('=')
                    })
            });
            let rejected = root.pflag_rejections(root_switches);
            if !rejected.is_empty() {
                crate::models::common::unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    self.domains(),
                    &rejected,
                );
                builder.argument_rejection(
                    model_node,
                    "the command may reject this global boolean value",
                );
            }
            if root.pflag_informational() {
                return true;
            }
            parsed
                .unknown_flags
                .retain(|(index, _)| !root.flags.iter().any(|flag| flag.index == *index));
        }
        parsed
            .operands
            .retain(|(index, _)| !covered.contains(index));
        if self.command_names.contains(&"mv") {
            let unknown = parsed.unknown_flags.len();
            parsed
                .unknown_flags
                .retain(|(_, raw)| !self.mv_rejects_long_option(raw, dialect));
            if parsed.unknown_flags.len() != unknown {
                builder.argument_rejection(model_node, "mv rejects an unknown long option");
            }
            // An empty destination cannot name the current directory.
            let destination = parsed
                .flags
                .iter()
                .rev()
                .find(|flag| matches!(flag.name.as_str(), "-t" | "--target-directory"))
                .and_then(|flag| flag.value.as_ref())
                .or_else(|| parsed.operands.last().map(|(_, word)| word));
            if destination.and_then(crate::word::Word::as_literal) == Some("") {
                crate::models::common::fs_full_no_spawn(builder);
                return false;
            }
        }
        let behaviors = self.behaviors(&parsed);
        // These Linux utility dialects handle informational options before
        // acting on operands. Other unlisted options stay unmodeled.
        let help_or_version = self.has_unlisted_help(dialect.platform)
            && behaviors.iter().any(|(_, parsed, _)| {
                // An earlier unknown option may take the help word as its value.
                parsed
                    .unknown_flags
                    .iter()
                    .min_by_key(|(index, _)| *index)
                    .is_some_and(|(_, option)| matches!(option.as_str(), "--help" | "--version"))
            });
        if help_or_version {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: BoundaryClass::Unmodeled,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: command_domains(&self.declaration)
                    .into_iter()
                    .map(Domain::new)
                    .collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some("help or version request the model does not list".into()),
            });
            return true;
        }
        if parsed.unknown_flags.is_empty() {
            for (behavior, selected, _) in &behaviors {
                for declaration in &behavior.flags {
                    if let Some(kind) = declaration.case_insensitive_match_kind.as_deref()
                        && let Some(flag) = selected
                            .flags
                            .iter()
                            .find(|flag| flag.enabled && declaration.names.contains(&flag.name))
                    {
                        crate::locale_match::record_invocation_locale_match(
                            builder,
                            ctx,
                            model_node,
                            flag.index,
                            kind,
                            crate::locale_match::LocaleCategory::CharacterType,
                        );
                    }
                }
            }
        }
        if let Some(subcommand) = self.abbreviated_subcommands(&parsed).first()
            && let Some((index, _)) = parsed.operands.get(subcommand.index)
        {
            let arg = crate::models::common::arg_node(builder, ctx, *index);
            builder.boundary(Boundary {
                reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
                class: BoundaryClass::Unmodeled,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: command_domains(&self.declaration)
                    .into_iter()
                    .map(Domain::new)
                    .collect(),
                provenance: vec![arg, model_node],
                limit: None,
                detail: Some(
                    "abbreviated command name resolves against the application's registered commands, which are not observed; another command may share the prefix and make it ambiguous"
                        .into(),
                ),
            });
        }
        for subcommand in &self.declaration.subcommands {
            if let Some((index, word)) = parsed.operands.get(subcommand.index)
                && word.as_literal().is_none()
                && {
                    let mut candidate = parsed.clone();
                    candidate.operands.remove(subcommand.index);
                    candidate.matches_allowed_literals(&subcommand.behavior)
                }
            {
                let arg = crate::models::common::arg_node(builder, ctx, *index);
                builder.boundary(Boundary {
                    reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    class: BoundaryClass::Unresolved,
                    scope: effinterp_proto::BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: command_domains(&self.declaration)
                        .into_iter()
                        .map(Domain::new)
                        .collect(),
                    provenance: vec![arg, model_node],
                    limit: None,
                    detail: Some("symbolic subcommand may select unmodeled behavior".into()),
                });
                break;
            }
        }

        let missing_values = parsed
            .flags
            .iter()
            .filter(|flag| {
                behaviors.iter().any(|(_, active, _)| {
                    active.flags.iter().any(|active| active.index == flag.index)
                })
            })
            .filter(|flag| flag.value.is_none() && flag.takes_value)
            .map(|flag| flag.name.as_str())
            .collect::<Vec<_>>();
        if !missing_values.is_empty() || behaviors.is_empty() {
            builder.boundary(Boundary {
                reason: if missing_values.is_empty() {
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS
                } else {
                    BoundaryReason::MISSING_REQUIRED_ARGUMENTS
                },
                class: BoundaryClass::Unmodeled,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: command_domains(&self.declaration)
                    .into_iter()
                    .map(Domain::new)
                    .collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some(if missing_values.is_empty() {
                    "recognized command form has no reviewed behavior".to_string()
                } else {
                    format!("missing flag values: {}", missing_values.join(", "))
                }),
            });
            return false;
        }
        // Standard input stands in for a file operand when the model sends
        // both to the same place, as `cat` does. Where every file the model
        // reads is program input, a file redirected onto standard input is
        // program input too; a digest or `file`, whose operand read states no
        // purpose, leaves the redirect as it is.
        if behaviors.iter().any(|(behavior, parsed, _)| {
            let mut reads = behavior
                .effects
                .iter()
                .flat_map(|rule| &rule.emit)
                .filter(|effect| effect.operation == "filesystem.read")
                .peekable();
            let reads_program_input = reads.peek().is_some()
                && reads.all(|effect| {
                    matches!(
                        effect.attributes.get("access_purpose"),
                        Some(AttributeDeclaration::ConstantString { value })
                            if value == "program_input"
                    )
                });
            let from_operand = |to: &BindingEndDeclaration| {
                behavior.bindings.iter().any(|binding| {
                    binding.to == *to
                        && matches!(
                            &binding.from,
                            BindingEndDeclaration::Effect { operation, .. }
                                if operation == "filesystem.read"
                        )
                })
            };
            reads_program_input
                && behavior.bindings.iter().any(|binding| {
                    binding.from
                        == BindingEndDeclaration::Port {
                            port: effinterp_proto::Port::Stdin,
                        }
                        && parsed.matches_rule_condition(&binding.when)
                        && from_operand(&binding.to)
                })
        }) {
            builder.note_stdin_consumed();
        }
        let mut unsupported_boundaries = BTreeMap::new();
        let mut names_nothing = false;
        if let Some((_, runner, _)) = behaviors.last().filter(|(behavior, runner, _)| {
            runner.argv_tail.is_some()
                || !behavior.nested_source.is_empty()
                    && behavior.effects.iter().any(|rule| {
                        rule.emit
                            .iter()
                            .any(|effect| effect.operation == "network.download")
                            && runner.matches_rule_condition(&rule.when)
                            && !runner.select_effect_sources(&rule.source).is_empty()
                    })
        }) {
            crate::models::pkgmgr::record_runner_option_downloads(
                builder,
                ctx,
                model_node,
                self.id,
                runner.flags.iter().filter(|flag| flag.enabled).map(|flag| {
                    (
                        flag.name.as_str(),
                        flag.value_index.unwrap_or(flag.index) as usize,
                        flag.value.as_ref(),
                    )
                }),
            );
        }
        for (behavior, parsed, suppress_extra_operands) in &behaviors {
            names_nothing |= apply_selected_behavior(
                behavior,
                parsed,
                *suppress_extra_operands,
                builder,
                ctx,
                model_node,
                &mut unsupported_boundaries,
            );
        }
        for ((reason, class, domains), (flags, operands)) in unsupported_boundaries {
            if flags.is_empty() && operands.is_empty() {
                continue;
            }
            let mut details = Vec::new();
            if !flags.is_empty() {
                details.push(format!(
                    "unrecognized flags: {}",
                    flags.into_values().collect::<Vec<_>>().join(", ")
                ));
            }
            if !operands.is_empty() {
                details.push(format!(
                    "unrecognized operands: {}",
                    operands.into_values().collect::<Vec<_>>().join(", ")
                ));
            }
            builder.boundary(Boundary {
                reason: model_boundary_reason(&reason),
                class,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: domains.into_iter().map(Domain::new).collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some(details.join("; ")),
            });
        }
        let reviewed_binding = self
            .causal_bindings(ctx.argv)
            .iter()
            .any(|binding| binding.assurance == effinterp_proto::CausalAssurance::Exact);
        if builder.effects_len() == first_effect
            && builder.boundaries_len() == first_boundary
            && !reviewed_binding
            && !names_nothing
            && !behaviors.iter().any(|(behavior, _, _)| behavior.inert)
        {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: BoundaryClass::Unmodeled,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: behaviors
                    .iter()
                    .flat_map(|(behavior, _, _)| behavior_domains(behavior))
                    .map(Domain::new)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some("recognized command form has no reviewed behavior".to_string()),
            });
        }
        false
    }
}

/// Unsupported flags and operands collected per boundary reason, class, and domains.
type UnsupportedBoundaries =
    BTreeMap<(String, BoundaryClass, Vec<String>), (BTreeMap<u32, String>, BTreeMap<u32, String>)>;

fn apply_selected_behavior(
    behavior: &BehaviorDeclaration,
    parsed: &ParsedInvocation,
    suppress_extra_operands: bool,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    unsupported_boundaries: &mut UnsupportedBoundaries,
) -> bool {
    // An option the model does not know keeps the effects the known words
    // name. The scan reads the word after it as an operand, so where the
    // option takes that word as its value the plan may name one target more
    // than the command reaches; the unrecognized-arguments boundary below
    // says the rest of the reading is not established.
    // Which words name files on disk, asked before the command's own effects
    // join the plan: a move deletes the source it is judged by.
    let words_on_disk = if behavior.transfers.is_empty() {
        Vec::new()
    } else {
        ctx.argv
            .iter()
            .map(|word| names_copied_file_on_disk(builder, ctx, word))
            .collect()
    };
    let (names_nothing, emitted) = apply_effect_rules(
        behavior,
        parsed,
        suppress_extra_operands,
        builder,
        ctx,
        model_node,
    );
    apply_stdin_read_attributes(behavior, parsed, ctx);
    apply_nested_source(behavior, parsed, builder, ctx, model_node);
    apply_nested_invocations(behavior, parsed, builder, ctx, model_node);
    record_declared_transfers(behavior, parsed, builder, &emitted, &words_on_disk);
    let missing = behavior
        .positionals
        .iter()
        .filter(|positional| {
            positional.required
                && !parsed.captures.contains_key(&positional.name)
                && !parsed.has_value(&positional.unless_value_flags)
        })
        .map(|positional| positional.name.as_str())
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        builder.boundary(Boundary {
            reason: BoundaryReason::MISSING_REQUIRED_ARGUMENTS,
            class: BoundaryClass::Unmodeled,
            scope: effinterp_proto::BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: behavior_domains(behavior)
                .into_iter()
                .map(Domain::new)
                .collect(),
            provenance: vec![model_node],
            limit: None,
            detail: Some(format!("missing positionals: {}", missing.join(", "))),
        });
    }
    for exclusive in &behavior.mutually_exclusive {
        let present = exclusive
            .flags
            .iter()
            .filter(|name| parsed.has(std::slice::from_ref(name)))
            .count();
        if present > 1 {
            builder.boundary(Boundary {
                reason: BoundaryReason::MUTUALLY_EXCLUSIVE_ARGUMENTS,
                class: BoundaryClass::Unmodeled,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: behavior_domains(behavior)
                    .into_iter()
                    .map(Domain::new)
                    .collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some(format!(
                    "mutually exclusive flags: {}",
                    exclusive.flags.join(", ")
                )),
            });
        }
    }
    for boundary in &behavior.boundaries {
        if parsed.matches_rule_condition(&boundary.when) {
            if boundary.reason == "dynamic_source" {
                crate::models::common::dynamic_source(
                    builder,
                    model_node,
                    "interpreter code source is not recoverable",
                );
                continue;
            }
            builder.boundary(Boundary {
                reason: model_boundary_reason(&boundary.reason),
                class: boundary.class,
                scope: boundary.scope,
                affected_resource: None,
                callee: None,
                domains: boundary.domains.iter().cloned().map(Domain::new).collect(),
                provenance: vec![model_node],
                limit: None,
                detail: boundary.detail.clone(),
            });
        }
    }
    if let Some(unsupported) = &behavior.unsupported {
        let unknown_flags = unsupported.unknown_flags && !parsed.unknown_flags.is_empty();
        // The option may be one the command defines and the model does not
        // list, so a refusal is evidence on the process, not an outcome.
        if unknown_flags && unsupported.refuses_unknown_flags {
            builder
                .argument_rejection(model_node, "the command refuses options it does not define");
        }
        let extra_operands =
            unsupported.extra_operands && !suppress_extra_operands && !parsed.operands.is_empty();
        if !unknown_flags && !extra_operands {
            return names_nothing;
        }
        let (flags, operands) = unsupported_boundaries
            .entry((
                unsupported.reason.clone(),
                unsupported.class,
                unsupported.domains.clone(),
            ))
            .or_default();
        if unknown_flags {
            for (index, _) in &parsed.unknown_flags {
                builder.reject_argument(model_node, *index);
            }
            flags.extend(
                parsed
                    .unknown_flags
                    .iter()
                    .map(|(index, name)| (*index, name.clone())),
            );
        }
        if extra_operands {
            operands.extend(
                parsed
                    .operands
                    .iter()
                    .map(|(index, word)| (*index, word.render_raw())),
            );
        }
    }
    names_nothing
}

/// Registry validation admits only registered reasons.
fn model_boundary_reason(reason: &str) -> BoundaryReason {
    BoundaryReason::registered(reason)
        .expect("validated model boundary reason")
        .reason
        .clone()
}

/// Hand the attributes the behavior states for a file redirected to the
/// command's standard input (`stdin_read`) to the shell, which adds them to
/// its read of that file once it knows the read is the one the command
/// consumes.
fn apply_stdin_read_attributes(
    behavior: &BehaviorDeclaration,
    parsed: &ParsedInvocation,
    ctx: &InvocationCtx,
) {
    let Some(read) = ctx
        .stdin
        .and_then(|stdin| stdin.file.as_ref())
        .and_then(|file| file.read.as_ref())
    else {
        return;
    };
    let unnamed = Word::new(Vec::new());
    for declaration in &behavior.stdin_read {
        if parsed.matches_rule_condition(&declaration.when) {
            read.evidence
                .borrow_mut()
                .extend(parsed.evaluate_effect_attributes(&declaration.attributes, &unnamed));
        }
    }
}
