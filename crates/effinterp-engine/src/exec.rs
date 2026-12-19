mod command_boundaries;
mod executable_scripts;
mod launch_timing;
mod model_option_unions;
mod native_loader_inputs;
mod path_search;
mod program_identity;
mod rejected_words;
mod terminal_delivery;
mod unresolved_head;

use effinterp_proto::{
    Condition, CoverageLevel, Domain, Effect, Modality, Operation, ProvenanceKind, ProvenanceRef,
    ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::common::{RuntimeSourceOutcome, arg_node};
use crate::models::{InvocationCtx, StdinValue, model_application_node};
use crate::nest::Nest;
use crate::value::SemanticValueKind;
use crate::word::Word;

pub(crate) use command_boundaries::unmodeled;
pub use executable_scripts::executable_subject;
use executable_scripts::{
    analyze_explicit_path_launch, analyze_model_path_script, launch_bound_shell_script,
    launched_bound_path,
};
pub(crate) use executable_scripts::{
    shebang_interpreter, shebang_subject, windows_executable_subject,
};
pub(crate) use launch_timing::deferred_launch;
pub use launch_timing::{DEFERRED_LAUNCH_MODEL, DETACHED_LAUNCH_MODEL};
use model_option_unions::branch_model_option_unions;
use native_loader_inputs::native_loader_inputs;
pub(crate) use path_search::SharedPathSearch;
pub use path_search::{
    PATH_SEARCH_MODEL, UNESTABLISHED_IDENTITY_MODEL, unestablished_identity_effects,
};
use path_search::{PathSelection, select_path_executable};
pub(crate) use path_search::{WindowsSearchShell, host_configured_search_path};
use program_identity::launch_identity_doubted;
pub(crate) use program_identity::{dispatch_program_name, established_program, fixed_program_name};
use program_identity::{identify_exec_process, platform_executable_name, windows_batch_program};
use rejected_words::read_without_rejected_words;
pub(crate) use rejected_words::stage_reading_without;
use terminal_delivery::terminal_carrier;
pub(crate) use terminal_delivery::terminal_delivery;
pub(crate) use unresolved_head::UnresolvedHead;
use unresolved_head::analyze_unresolved_head;

/// The inputs a runtime reads before it runs its program, which its argv
/// selects: Bun's and Deno's sources and Composer's plugins.
fn runtime_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    dispatch_name: &str,
    arg0: ProvenanceRef,
) {
    if dispatch_name == "bun" {
        crate::models::nodeexec::bun_runtime_inputs(builder, ctx, arg0);
    } else if dispatch_name == "deno" {
        crate::models::nodeexec::deno_runtime_inputs(builder, ctx, arg0);
    } else if dispatch_name == "composer"
        && ctx
            .argv
            .get(1)
            .and_then(Word::as_literal)
            .is_some_and(|subcommand| matches!(subcommand, "install" | "update"))
        && !ctx
            .argv
            .iter()
            .filter_map(Word::as_literal)
            .any(|option| option == "--no-plugins")
    {
        crate::models::pkgmgr::composer_plugin_inputs(builder, ctx, arg0);
    }
}

/// Analyze one argv invocation into the builder. `scope` is the provenance
/// node of the nested invocation that produced this argv, or None at the
/// top level; `depth` bounds further nesting the invocation's model spawns.
#[allow(clippy::too_many_arguments)]
pub(crate) fn analyze_exec(
    builder: &mut PlanBuilder,
    nest: &Nest,
    argv: &[Word],
    stdin: Option<&StdinValue>,
    unresolved_head: UnresolvedHead,
    argv_union_groups: Option<&[Option<ProvenanceRef>]>,
    argv_provenance: Option<&[Vec<ProvenanceRef>]>,
    cwd: Option<&str>,
    runtime_cwd: Option<&str>,
    command_search_path: Option<ResourceExpr>,
    shell_text_executable: bool,
    windows_search_shell: WindowsSearchShell,
    ignores_execute_bit: bool,
    scope: Option<ProvenanceRef>,
    cwd_node: Option<ProvenanceRef>,
    depth: u64,
) -> bool {
    let cwd_resource = scope
        .and_then(|_| builder.current_execution_cwd())
        .or_else(|| {
            cwd.map(|cwd| ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath {
                    path: crate::paths::normalize_cwd(cwd),
                },
            })
        })
        .or_else(|| builder.current_execution_cwd());
    let mut ctx = InvocationCtx {
        argv,
        stdin,
        argv_provenance,
        cwd,
        cwd_resource: cwd_resource.clone(),
        runtime_cwd,
        scope,
        cwd_node,
        nest,
        depth,
        model_stack: Vec::new(),
    };
    let arg0 = builder.node(
        ProvenanceKind::Argument { index: 0 },
        &ctx.arg_antecedents(0),
    );

    // A Windows host also separates path components with `\`; elsewhere a
    // backslash is part of the file name.
    let dialect = ctx.os_dialect(builder);
    let separators: &[char] = if dialect == effinterp_proto::OsDialect::Windows {
        &['/', '\\']
    } else {
        &['/']
    };
    let (literal_basename, process) =
        identify_exec_process(argv, cwd_resource, runtime_cwd, separators);
    let name = match process.as_ref().map(|value| &value.kind) {
        Some(SemanticValueKind::Process { executable, .. }) if !executable.is_empty() => {
            executable.clone()
        }
        _ => {
            analyze_unresolved_head(builder, &ctx, arg0, unresolved_head);
            return false;
        }
    };
    let bare = argv[0].as_literal() == Some(name.as_str());
    let windows_batch = windows_batch_program(&name, dialect);
    let platform_name = platform_executable_name(builder, &ctx, arg0, &name, bare, dialect);
    let renamed = platform_name.is_some();
    let name = platform_name.unwrap_or(name);
    let mut process = process.unwrap();
    let cache_query =
        bare && builder.is_host_realm() && crate::models::cache_query::is_cache_query(&ctx, &name);
    let cache_search_path = cache_query
        .then(|| {
            crate::models::cache_query::cache_query_search_path(
                builder,
                &ctx,
                &name,
                arg0,
                command_search_path.as_ref(),
            )
        })
        .flatten();
    let scoped_cache_lookup = cache_search_path.is_some();
    let PathSelection {
        outcome: path_outcome,
        certified,
        judged_by_name,
        limit_cut,
        search_path_unreadable,
    } = select_path_executable(
        builder,
        &ctx,
        arg0,
        command_search_path.clone().or(cache_search_path.flatten()),
        shell_text_executable,
        windows_search_shell,
    );
    // PATH selection is additional evidence for a slash-free argv[0]. An
    // observed search must establish the selected executable before a
    // basename model can be used; otherwise a same-named model could certify
    // the wrong file. Ambient PATH absence keeps the historical catalog
    // lookup. Absolute-path executables ignore PATH. A search certified by
    // host observation names the executable's path.
    if let Some(selected) = certified.as_ref()
        && let SemanticValueKind::Process { path, .. } = &mut process.kind
    {
        *path = Some(selected.path.clone());
    }
    native_loader_inputs(builder, &ctx, arg0);
    // A case-folded or Windows suffix spelling selects the catalog model and
    // its interpretation, but never the host identity or evidence,
    // which the original argv above established from the real executable.
    let dispatch_name = crate::models::folded_program(&name).unwrap_or_else(|| name.clone());
    runtime_inputs(builder, &ctx, &dispatch_name, arg0);
    // A prior mutation of the selected path invalidates a model identified
    // only by its basename. Resolve the written program or retain its boundary.
    // A launch through a bound path (`"$d/git"`) compares the bound file the
    // call's writes name.
    let written_executable = argv[0]
        .as_literal()
        .filter(|path| path.contains(separators))
        .map(|_| ctx.resolve_fs_word(&argv[0]))
        .or_else(|| launched_bound_path(&ctx))
        .is_some_and(|launched| {
            builder
                .executable_was_written(&launched, dialect == effinterp_proto::OsDialect::Windows)
        });
    // A PATH search that ends in a boundary leaves the executable's identity
    // unestablished, not refuted: the spelled program most likely runs, so
    // its model applies beside the search's own boundary. Its effects carry
    // the unestablished identity (`UNESTABLISHED_IDENTITY_MODEL`), which
    // raises their dangers and refuses every excuse that needs the program
    // itself.
    let unresolved_identity = path_outcome == Some(RuntimeSourceOutcome::Boundary);
    // A certified batch launcher can have its own execution in the plan and
    // still suggest the catalog command that its spelled name forwards to.
    let certified_batch = certified.as_ref().is_some_and(|selected| {
        windows_batch_program(&selected.entry, dialect)
            || windows_batch_program(&selected.path, dialect)
    });
    let batch_launcher = windows_batch || certified_batch;
    let selected_batch_script =
        windows_batch && certified_batch && path_outcome == Some(RuntimeSourceOutcome::Selected);
    if cache_query
        && dispatch_name == name
        && !written_executable
        && !batch_launcher
        && argv_union_groups.is_none_or(|groups| groups.iter().all(Option::is_none))
    {
        use crate::models::cache_query::{CacheQueryInstallation, CacheQueryLookup};
        let lookup = match (&certified, path_outcome) {
            (Some(selected), None | Some(RuntimeSourceOutcome::Selected)) => {
                Some(CacheQueryLookup::Certified(CacheQueryInstallation {
                    entry: &selected.entry,
                    path: &selected.path,
                    certificate: selected.certificate,
                    source_selected: path_outcome == Some(RuntimeSourceOutcome::Selected),
                }))
            }
            // The basename model runs, as it does for an unsearched PATH. A
            // search judged by name establishes no installation to read.
            (None, None) if !judged_by_name => Some(CacheQueryLookup::Unobserved { launch: arg0 }),
            _ => None,
        };
        if let Some(lookup) = lookup {
            crate::models::cache_query::record_cache_query(
                builder,
                &ctx,
                &name,
                lookup,
                command_search_path.as_ref(),
            );
        } else {
            crate::models::cache_query::request_cache_settings(
                builder,
                &ctx,
                &name,
                arg0,
                command_search_path.as_ref(),
            );
        }
    }
    let model = (!written_executable)
        .then(|| nest.catalog.find(&name))
        .flatten()
        .filter(|model| {
            model.accepts_argv(argv)
                && (!model.requires_established_identity(&ctx)
                    || !batch_launcher && established_program(&argv[0], dialect))
                && (path_outcome.is_none() || unresolved_identity || selected_batch_script)
        });
    // A program the launch does not establish runs the model by its name:
    // the unestablished identity reaches the launch's own effect and each
    // effect the model states, also those of any child it launches, where
    // every excuse that needs the program itself, and the resource frontier,
    // read it. An unresolved PATH search keeps a model's conservative
    // bare-name effects unmarked where the model provides them.
    let identity = model
        .is_some_and(|model| {
            batch_launcher
                || launch_identity_doubted(
                    &argv[0],
                    dialect,
                    certified.as_ref(),
                    search_path_unreadable,
                )
                || unresolved_identity && !model.keeps_catalog_effects_under_unresolved_identity()
        })
        .then(|| {
            builder.node(
                ProvenanceKind::ModelApplication {
                    model: UNESTABLISHED_IDENTITY_MODEL.to_string(),
                },
                &[arg0],
            )
        });
    let mut process_effect = None;
    if model.is_none_or(|model| model.records_process()) {
        let mut provenance = if ctx.argv_provenance.is_some() {
            argv.iter()
                .enumerate()
                .map(|(index, _)| {
                    builder.node(
                        ProvenanceKind::Argument {
                            index: index as u32,
                        },
                        &ctx.arg_antecedents(index as u32),
                    )
                })
                .collect()
        } else {
            vec![arg0]
        };
        provenance.extend(certified.as_ref().map(|selected| selected.certificate));
        provenance.extend(identity);
        if ctx.tracks_host_context_environment() {
            provenance.extend(ctx.cwd_node);
        }
        let mut attributes = std::collections::BTreeMap::new();
        if !batch_launcher
            && !unresolved_identity
            && !judged_by_name
            && model.is_some_and(|model| !model.may_print_environment())
        {
            attributes.insert(
                "environment_output".to_owned(),
                effinterp_proto::AttrValue::String("none".into()),
            );
        }
        if scoped_cache_lookup && !batch_launcher {
            attributes.insert(
                "cache_query_path".into(),
                effinterp_proto::AttrValue::Bool(true),
            );
        }
        process_effect = builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("process.exec"),
            resource: process.lower_resource(),
            attributes,
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
    }
    if !batch_launcher && terminal_carrier(builder, &ctx, &name, arg0) {
        return true;
    }

    builder.record_launch_name(&name);
    match model {
        Some(model) => {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            let explicit_path = argv[0]
                .as_literal()
                .filter(|path| path.contains(separators));
            if let Some(path) = explicit_path.filter(|_| windows_batch) {
                // A name can suggest a launcher model while the actual batch
                // file supplies its own execution inputs and effects.
                analyze_explicit_path_launch(
                    builder,
                    &ctx,
                    arg0,
                    path,
                    &name,
                    dialect,
                    ignores_execute_bit,
                    shell_text_executable,
                );
            } else if let Some(path) =
                explicit_path.filter(|_| !established_program(&argv[0], dialect))
            {
                analyze_model_path_script(
                    builder,
                    &ctx,
                    arg0,
                    path,
                    dialect,
                    ignores_execute_bit,
                    shell_text_executable,
                );
            } else {
                launch_bound_shell_script(builder, &ctx, arg0);
            }
            let model_node = model_application_node(
                builder,
                model,
                &[arg0].into_iter().chain(identity).collect::<Vec<_>>(),
            );
            let mut model_argv;
            if argv[0].as_literal().is_none() || renamed {
                model_argv = argv.to_vec();
                // A binary model can read the actual launch directory. A
                // batch model describes the command the script may forward to.
                model_argv[0] = Word::literal(match (argv[0].as_literal(), literal_basename) {
                    (Some(path), Some(basename)) if !bare && !windows_batch => {
                        format!("{}{name}", &path[..path.len() - basename.len()])
                    }
                    _ => name.clone(),
                });
                ctx.argv = &model_argv;
            }
            ctx.model_stack.push(model.id());
            if limit_cut {
                let execution = builder.current_execution();
                builder.limit_cut_lookups.insert(execution);
            }
            // A search judged by name (`PathSelection::judged_by_name`: an
            // unread step, an unreadable PATH entry or an unanswered entry
            // left it in doubt) or one that ended unresolved runs the model as
            // the command typed alone, where PATH goes unsearched: its effects
            // are as certain as they are there, and the doubt is the gap the
            // search or the step recorded, with the unresolved identity on
            // each effect's provenance. A search an analysis limit cut keeps
            // the choice open: its effects are possible, so none undoes an
            // earlier step.
            if limit_cut {
                // One arm of an open choice of executable, named by the
                // launch's own words.
                let launch = argv
                    .iter()
                    .map(|word| word.as_literal().unwrap_or("?"))
                    .collect::<Vec<_>>()
                    .join(" ");
                builder.push_condition(Condition::from_source(
                    &launch,
                    effinterp_proto::ByteSpan {
                        start: 0,
                        end: launch.len() as u32,
                    },
                    // Cut by a limit, some program of this name does run;
                    // which PATH entry holds it is the open branch, as for
                    // `path_search::possible_launch`.
                    effinterp_proto::ConditionKind::Branch,
                    0,
                    2,
                    false,
                    false,
                ));
            }
            let effect_start = builder.effects_len();
            let boundary_start = builder.boundaries_len();
            let outer_executable = std::mem::replace(
                &mut builder.certified_executable,
                certified.as_ref().map(|selected| selected.path.clone()),
            );
            if let Some(branches) = branch_model_option_unions(
                builder,
                arg0,
                ctx.argv,
                argv_union_groups,
                nest.limits.value_limits(),
            ) {
                for argv in &branches {
                    let branch_ctx = InvocationCtx {
                        argv,
                        stdin: ctx.stdin,
                        argv_provenance: ctx.argv_provenance,
                        cwd: ctx.cwd,
                        cwd_resource: ctx.cwd_resource.clone(),
                        runtime_cwd: ctx.runtime_cwd,
                        scope: ctx.scope,
                        cwd_node: ctx.cwd_node,
                        nest: ctx.nest,
                        depth: ctx.depth,
                        model_stack: ctx.model_stack.clone(),
                    };
                    model.apply(builder, &branch_ctx, model_node);
                }
            } else {
                let checkpoint = rejected_words::has_option_word(ctx.argv).then(|| {
                    (
                        builder.checkpoint(),
                        builder.budget().filesystem_snapshot(),
                        (
                            builder.argument_rejections_len(),
                            builder.rejected_arguments_len(),
                        ),
                    )
                });
                model.apply(builder, &ctx, model_node);
                if let Some((checkpoint, filesystem, rejections_from)) = checkpoint {
                    read_without_rejected_words(
                        builder,
                        model,
                        matches!(dispatch_name.as_str(), "bun" | "deno" | "composer").then_some(
                            &|builder: &mut PlanBuilder, ctx: &InvocationCtx| {
                                runtime_inputs(builder, ctx, &dispatch_name, arg0)
                            },
                        ),
                        &ctx,
                        model_node,
                        process_effect.map(|index| index as usize),
                        effect_start,
                        boundary_start,
                        rejections_from,
                        filesystem,
                        checkpoint,
                    );
                }
            }
            builder.certified_executable = outer_executable;
            if nest.execute_umask_uncertain.get() {
                for index in effect_start..builder.effects_len() {
                    if builder.effect_execution(index) == Some(builder.current_execution())
                        && builder.effect_string_attribute(index, "action") == Some("chmod")
                    {
                        builder.set_effect_string_attribute(index, "execute_umask", "uncertain");
                    }
                }
            }
            if limit_cut {
                builder.pop_condition();
            }
            true
        }
        None => {
            if path_outcome == Some(RuntimeSourceOutcome::Selected) {
                return false;
            }
            let Some(path) = argv[0]
                .as_literal()
                .filter(|path| path.contains(separators))
            else {
                // `exec CMD ...` launched as a program (`env exec CMD`) rather
                // than read by a shell. Stock systems ship no `exec` executable,
                // so the launch either fails or reaches one on PATH; the plan
                // takes the builtin's reading and runs CMD. Options stay
                // unmodeled: the shell frontend owns their grammar.
                if argv[0].as_literal() == Some("exec")
                    && argv
                        .get(1)
                        .and_then(Word::as_literal)
                        .is_some_and(|command| !command.is_empty() && !command.starts_with('-'))
                {
                    let command = arg_node(builder, &ctx, 1);
                    let argv_provenance = ctx.argv_provenance_range(builder, 1..argv.len());
                    ctx.nest_exec(
                        builder,
                        &argv[1..],
                        cwd,
                        Some(argv_provenance.as_slice()),
                        &[arg0, command],
                    );
                    return false;
                }
                launch_bound_shell_script(builder, &ctx, arg0);
                unmodeled(builder, arg0, &format!("no model for command {name:?}"));
                return false;
            };
            analyze_explicit_path_launch(
                builder,
                &ctx,
                arg0,
                path,
                &name,
                dialect,
                ignores_execute_bit,
                shell_text_executable,
            );
            false
        }
    }
}
