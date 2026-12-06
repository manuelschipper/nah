use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{
    RuntimeSourceLanguage, opaque_source, runtime_searched_source, runtime_selected_source,
    runtime_unobserved_input, shell_launch_arguments,
};
use crate::nest::Transition;
use crate::program_roles::{ProgramCapability, shell_has_capability};
use crate::word::Word;
use effinterp_proto::{
    Effect, ExecutionEdgeKind, ExecutionInputReason, ExecutionInputRole, ExecutionPhase,
    ExecutionRealm, ExecutionSelector, Modality, Operation, ProvenanceRef, RequestAssurance,
    ResourceExpr, Subject,
};

use super::BashOptions;
use super::zsh_short_option;

pub(super) fn bash_startup_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    options: &BashOptions,
    arguments: Option<&[(Word, ProvenanceRef)]>,
    stdin: bool,
) {
    // Both releases select login profiles before choosing the interactive
    // rcfile or the noninteractive BASH_ENV. A POSIX interactive shell uses ENV.
    let env_posix = ctx
        .environment_value("SHELLOPTS")
        .filter(|_| options.imports_shellopts());
    let posix = options.posix.unwrap_or_else(|| {
        ctx.environment_value("POSIXLY_CORRECT").is_some()
            || ctx.environment_value("POSIX_PEDANTIC").is_some()
    }) || matches!(&env_posix, Some(ResourceExpr::Literal { value }) if value.split(':').any(|name| name == "posix"));
    let mode_uncertain =
        env_posix.is_some_and(|value| !matches!(value, ResourceExpr::Literal { .. }));
    if mode_uncertain && !posix {
        startup_gap(
            builder,
            ctx,
            "$SHELLOPTS (Bash POSIX mode)",
            ExecutionSelector::Environment {
                variable: "SHELLOPTS".into(),
            },
        );
    }
    if let Some(flag) = options.login.filter(|_| !posix && !options.no_profile) {
        if options.interactive || mode_uncertain {
            startup_gap(
                builder,
                ctx,
                &format!("Bash {flag} login profiles"),
                ExecutionSelector::Convention {
                    name: format!("Bash {flag} login profiles"),
                },
            );
        } else {
            bash_login_profiles(builder, ctx, model_node, flag);
        }
    }
    if options.interactive {
        if posix {
            if !options.privileged {
                shell_environment_startup(builder, ctx, model_node, "ENV", arguments, false);
            }
        } else if options.login.is_none() && !options.no_rc {
            if let Some((flag, index)) = options.rcfile {
                let selector = ExecutionSelector::RuntimeOption {
                    option: flag.into(),
                };
                if let Some(path) = ctx
                    .script_operand_path(&ctx.argv[index])
                    .filter(|path| !path.is_empty())
                    && !mode_uncertain
                {
                    *ctx.nest.shell_arguments.borrow_mut() = arguments.map(<[_]>::to_vec);
                    runtime_selected_source(
                        builder,
                        ctx,
                        model_node,
                        &path,
                        ExecutionInputRole::UnexpectedSelected,
                        ExecutionPhase::Startup,
                        selector,
                        RuntimeSourceLanguage::Shell,
                    );
                    ctx.nest.shell_arguments.borrow_mut().take();
                } else {
                    startup_gap(builder, ctx, flag, selector);
                }
            } else {
                startup_gap(
                    builder,
                    ctx,
                    "Bash -i interactive rcfiles",
                    ExecutionSelector::Convention {
                        name: "Bash -i interactive rcfiles".into(),
                    },
                );
            }
        }
        return;
    }
    // A named rcfile can also run on a terminal or in Bash's remote-shell
    // startup branch. Neither terminal status nor the remote connection is
    // established by an ordinary command line.
    if let Some((flag, _)) = options.rcfile.filter(|_| {
        !posix && !options.no_rc && options.login.is_none() && (options.command || stdin)
    }) {
        startup_gap(
            builder,
            ctx,
            flag,
            ExecutionSelector::RuntimeOption {
                option: flag.into(),
            },
        );
    }
    if !posix && !options.privileged {
        shell_environment_startup(
            builder,
            ctx,
            model_node,
            "BASH_ENV",
            arguments,
            options.noexec,
        );
    }
}

/// A non-interactive login bash (`bash -lc`, `bash --login script`) first
/// runs `/etc/profile` and then the first of `~/.bash_profile`,
/// `~/.bash_login` and `~/.profile` that exists; it reads `BASH_ENV` after
/// them. A home directory that is not one literal path leaves the selection
/// unobserved. The files are walked in their own share of the deadline; a
/// walk that runs out of it leaves them unread, and the command after them
/// keeps its whole budget.
fn bash_login_profiles(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    flag: &str,
) {
    let (homes, uncertain) = startup_source_paths(ctx, &ctx.nest.home_directory_value());
    let ([home], false) = (homes.as_slice(), uncertain) else {
        // Selecting by HOME asks for its value, so the analysis that has
        // it can name the files.
        startup_gap(
            builder,
            ctx,
            "bash startup directory",
            ExecutionSelector::Environment {
                variable: "HOME".into(),
            },
        );
        return;
    };
    let read = ctx.nest.walk_startup_files(builder, |builder| {
        for (request, candidates) in [
            ("/etc/profile", vec!["/etc/profile".to_string()]),
            (
                "~/.bash_profile",
                [".bash_profile", ".bash_login", ".profile"]
                    .iter()
                    .map(|name| format!("{home}/{name}"))
                    .collect(),
            ),
        ] {
            runtime_searched_source(
                builder,
                ctx,
                model_node,
                request,
                candidates,
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Startup,
                ExecutionSelector::Convention {
                    name: format!("bash startup {request}"),
                },
                RuntimeSourceLanguage::StartupShell,
                false,
            );
        }
    });
    if !read {
        // The footing of a login shell whose profiles were never read, as
        // before Nah read them, but saying why: their time ran out.
        let name = format!("Bash {flag} login profiles");
        runtime_unobserved_input(
            builder,
            ctx,
            &name,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Startup,
            ExecutionSelector::Convention { name: name.clone() },
            ExecutionInputReason::BudgetRefused {
                limit: "startup_allowance".into(),
            },
        );
    }
}

fn startup_gap(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    name: &str,
    selector: ExecutionSelector,
) {
    runtime_unobserved_input(
        builder,
        ctx,
        name,
        ExecutionInputRole::UnexpectedSelected,
        ExecutionPhase::Startup,
        selector,
        ExecutionInputReason::Ambiguous,
    );
}

/// Select shell startup inputs before dispatching the requested script.
/// Ambient profile files stay outside this selection.
pub(super) fn shell_startup_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    source_index: usize,
    // Where the launch's `$0`, `$1`, ... start: the script operand itself, or
    // the word after a `-c` command string. `None` when they are not modeled.
    arguments_start: Option<usize>,
) {
    let shell = ctx.argv[0]
        .as_literal()
        .and_then(|name| name.rsplit('/').next())
        .unwrap_or_default();
    let options = &ctx.argv[1..source_index.min(ctx.argv.len())];
    if shell == "zsh" {
        zsh_startup_input(builder, ctx, model_node, source_index);
        return;
    }
    if shell_has_capability(shell, ProgramCapability::CshStartup) {
        if shell_startup_flag(options, 'f', "rcs", true, false) {
            return;
        }
        let value = ctx.nest.home_directory_value();
        let (directories, uncertain) = startup_source_paths(ctx, &value);
        if uncertain {
            crate::models::common::runtime_unobserved_input(
                builder,
                ctx,
                "csh startup directory",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Startup,
                ExecutionSelector::Environment {
                    variable: "HOME".into(),
                },
                ExecutionInputReason::Ambiguous,
            );
        }
        for directory in directories {
            for name in if shell == "tcsh" {
                &[".tcshrc", ".cshrc"][..]
            } else {
                &[".cshrc"][..]
            } {
                written_shell_startup(
                    builder,
                    ctx,
                    model_node,
                    &format!("{directory}/{name}"),
                    shell,
                );
            }
        }
        return;
    }
    if !shell_has_capability(shell, ProgramCapability::EnvStartup)
        || !shell_startup_flag(options, 'i', "interactive", false, false)
    {
        return;
    }
    if options.iter().filter_map(Word::as_literal).any(|option| {
        option.starts_with('-') && !option.starts_with("--") && option[1..].contains('p')
    }) {
        return;
    }
    let arguments = arguments_start
        .filter(|start| *start < ctx.argv.len())
        .map(|start| shell_launch_arguments(builder, ctx, start));
    shell_environment_startup(builder, ctx, model_node, "ENV", arguments.as_deref(), false);
}

fn shell_environment_startup(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    variable: &str,
    arguments: Option<&[(Word, ProvenanceRef)]>,
    parse_only: bool,
) {
    if ctx.nest.current_environment_unsets().contains(variable) {
        return;
    }
    let value = ctx.environment_value(variable);
    if value.is_none() {
        crate::models::common::runtime_unobserved_input(
            builder,
            ctx,
            &format!("${variable}"),
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Startup,
            ExecutionSelector::Environment {
                variable: variable.into(),
            },
            ExecutionInputReason::Ambiguous,
        );
        return;
    }
    let value = value.unwrap();
    let (paths, uncertain) = startup_source_paths(ctx, &value);
    if uncertain {
        crate::models::common::runtime_unobserved_input(
            builder,
            ctx,
            &format!("${variable}"),
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Startup,
            ExecutionSelector::Environment {
                variable: variable.into(),
            },
            ExecutionInputReason::Ambiguous,
        );
    }
    if parse_only {
        for path in paths.into_iter().filter(|path| !path.is_empty()) {
            builder.effect(Effect {
                request_assurance: RequestAssurance::Conservative,
                id: Default::default(),
                operation: Operation::new("filesystem.read"),
                resource: ctx.resolve_fs_word(&Word::literal(path)),
                attributes: Default::default(),
                modality: Modality::May,
                realm: ExecutionRealm::Host,
                condition: None,
                execution: Default::default(),
                provenance: vec![model_node],
            });
        }
        return;
    }
    // Bash 5 binds the launch's `$0`, `$1`, ... before it reads the startup
    // file, so the file sees the launch's positional parameters.
    for path in paths.into_iter().filter(|path| !path.is_empty()) {
        *ctx.nest.shell_arguments.borrow_mut() = arguments.map(<[_]>::to_vec);
        runtime_selected_source(
            builder,
            ctx,
            model_node,
            &path,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Startup,
            ExecutionSelector::Environment {
                variable: variable.into(),
            },
            RuntimeSourceLanguage::Shell,
        );
    }
    ctx.nest.shell_arguments.borrow_mut().take();
}

fn zsh_startup_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    source_index: usize,
) {
    use effinterp_proto::{ExecutionInputRole, ExecutionPhase, ExecutionSelector};

    let options = &ctx.argv[1..source_index.min(ctx.argv.len())];
    let login = shell_startup_flag(options, 'l', "login", false, true);
    let interactive = shell_startup_flag(options, 'i', "interactive", false, true);
    let rcs = !shell_startup_flag(options, 'f', "rcs", true, true);
    let global_rcs = !shell_startup_flag(options, 'd', "globalrcs", true, true);
    let variable = if ctx.environment_value("ZDOTDIR").is_some() {
        "ZDOTDIR"
    } else {
        "HOME"
    };
    let directory = ctx
        .environment_value("ZDOTDIR")
        .or_else(|| ctx.environment_value("HOME"));
    let (directories, uncertain) = directory
        .as_ref()
        .map_or((Vec::new(), true), |value| startup_source_paths(ctx, value));
    let mut files = vec!["/etc/zshenv".to_string()];
    if rcs {
        if uncertain {
            crate::models::common::runtime_unobserved_input(
                builder,
                ctx,
                "zsh startup directory",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Startup,
                ExecutionSelector::Environment {
                    variable: variable.into(),
                },
                effinterp_proto::ExecutionInputReason::Ambiguous,
            );
        }
        for directory in &directories {
            files.push(format!("{directory}/.zshenv"));
        }
        for (selected, name) in [
            (login, "zprofile"),
            (interactive, "zshrc"),
            (login, "zlogin"),
        ] {
            if selected {
                if global_rcs {
                    files.push(format!("/etc/{name}"));
                }
                for directory in &directories {
                    files.push(format!("{directory}/.{name}"));
                }
            }
        }
    }
    for file in files {
        written_shell_startup(builder, ctx, model_node, &file, "zsh");
    }
}

/// Literal alternatives remain selectable even when a conditional export also
/// retains an unknown value. The unknown branch still needs a startup boundary.
fn startup_source_paths(ctx: &InvocationCtx, value: &ResourceExpr) -> (Vec<String>, bool) {
    let mut pending = vec![value];
    let mut paths = Vec::new();
    let mut uncertain = false;
    while let Some(value) = pending.pop() {
        if let ResourceExpr::Union { alternatives } = value {
            pending.extend(alternatives.iter().rev());
        } else if let Some(path) = ctx
            .script_operand_path(&crate::nest::argument_word(value))
            .filter(|path| !path.contains(['$', '`', '~']))
        {
            if !paths.contains(&path) {
                paths.push(path);
            }
        } else {
            uncertain = true;
        }
    }
    (paths, uncertain)
}

/// Options are applied in order: `-o norcs`, `+o rcs`, and `-f` disable
/// profiles, while a later `-o rcs` enables them again.
fn shell_startup_flag(
    options: &[Word],
    short: char,
    name: &str,
    inverted: bool,
    zsh: bool,
) -> bool {
    let mut enabled = false;
    let mut index = 0;
    while let Some(option) = options.get(index).and_then(Word::as_literal) {
        let minus = option.starts_with('-');
        let (cluster, named) = if zsh {
            zsh_short_option(option)
        } else if matches!(option, "-o" | "+o") {
            (&option[..1], Some(""))
        } else {
            (option, None)
        };
        if let Some(value) = named {
            if cluster[1..].contains(short) {
                enabled = minus;
            }
            let value = if value.is_empty() {
                index += 1;
                options.get(index).and_then(Word::as_literal)
            } else {
                Some(value)
            };
            if let Some(value) = value {
                let (value, negative) = value
                    .strip_prefix("no")
                    .map_or((value, false), |value| (value, true));
                if value == name {
                    enabled = (minus != negative) != inverted;
                }
            }
        } else if let Some(value) = option.strip_prefix("--") {
            let (value, negative) = value
                .strip_prefix("no-")
                .map_or((value, false), |value| (value, true));
            if value.replace('-', "") == name {
                enabled = negative == inverted;
            }
        } else if option.starts_with(['-', '+']) && option[1..].contains(short) {
            enabled = minus;
        }
        index += 1;
    }
    enabled
}

fn written_shell_startup(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    file: &str,
    shell: &str,
) {
    use effinterp_proto::{ExecutionInputRole, ExecutionPhase, ExecutionSelector};
    let Some((_, path)) = crate::paths::join_source_path(ctx.runtime_cwd, file) else {
        opaque_source(
            builder,
            model_node,
            "shell startup path is not statically recoverable",
        );
        return;
    };
    // Ambient profiles are outside this selection: only a file this
    // command changes supplies startup source here.
    use crate::builder::WrittenSource;
    let written = builder.written_source(&path, |_, _| false);
    if matches!(written, WrittenSource::Host) {
        return;
    }
    let mut fragments = match written {
        WrittenSource::Ambiguous
        | WrittenSource::Stale { .. }
        | WrittenSource::Conditional { .. } => builder.written_source_fragments(&path),
        _ => Vec::new(),
    };
    let selected = runtime_selected_source(
        builder,
        ctx,
        model_node,
        file,
        ExecutionInputRole::UnexpectedSelected,
        ExecutionPhase::Startup,
        ExecutionSelector::Convention {
            name: format!("{shell} startup {file}"),
        },
        RuntimeSourceLanguage::Shell,
    );
    if !selected && matches!(written, WrittenSource::Appended { .. }) {
        fragments = builder.written_source_fragments(&path);
    }
    // Keep the unresolved read, and also analyze bytes an earlier write may
    // have supplied. Neither branch claims the ambient file was observed.
    for source in fragments {
        ctx.nest.nest(
            builder,
            Transition::file(Subject::Shell {
                source,
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            })
            .origin(path.clone())
            .kind(ExecutionEdgeKind::Startup),
            &[model_node],
            ctx.depth,
        );
    }
}
