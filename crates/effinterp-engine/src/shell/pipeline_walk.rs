//! Pipeline walk: one `a | b | c` pipeline as flow stages. Each stage is a
//! simple command or a compound command reading the previous stage's output;
//! the walk joins their stdin and stdout, hands `find`'s printed paths to the
//! `xargs` after it, and marks the environment values the last stage prints.

use effinterp_proto::{ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::flow::Descriptor;
use crate::models::{PrintedPathDelimiter, PrintedPaths, StdinFile, StdinValue};
use crate::word::{Word, WordPart};

use super::captured_file::captured_file_path;
use super::disclosed_environment_reads::{PipedValues, mark_disclosed_environment_reads};
use super::parse::{ShellGroupKind, ShellItem, ShellSimpleCommand};
use super::shell_env::ShellEnv;
use super::{Shell, Termination, eval, jobs, literal_word_text, parse};

/// `source` and `.` run what they read on standard input as code: bind the
/// stage's stdin to every `process.code_execution` effect it states.
fn add_source_causal_binding(
    name: Option<&str>,
    bindings: &mut Vec<crate::models::ModelCausalBinding>,
) {
    if matches!(name, Some("source" | ".")) {
        bindings.push(crate::models::ModelCausalBinding {
            assurance: effinterp_proto::CausalAssurance::Exact,
            from: crate::models::ModelBindingEnd::Port(effinterp_proto::Port::Stdin),
            to: crate::models::ModelBindingEnd::Effect {
                operation: "process.code_execution".into(),
                selection: effinterp_model_schema::EffectSelection::All,
            },
        });
    }
}

impl Shell<'_> {
    /// The unmerged-path listing Git writes directly to the pipe. Other
    /// commands (including filters) get no credit for preserving its output.
    fn git_unmerged_stdout(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        cmd: &ShellSimpleCommand,
    ) -> Option<StdinValue> {
        if !cmd.assignments.is_empty()
            || !cmd.redirs.is_empty()
            || !env.redirections.is_empty()
            || env.may_redefine("git")
            || env.unread_alias_names
            || env.unread_aliases.contains("git")
            || env.hashed.contains_key("git")
            || env.uncertain_bindings.contains("git")
        {
            return None;
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: cwd },
        } = env.cwd_resource.as_ref()?
        else {
            return None;
        };
        let [git, diff, options @ ..] = cmd.words.as_slice() else {
            return None;
        };
        if literal_word_text(git).as_deref() != Some("git")
            || literal_word_text(diff).as_deref() != Some("diff")
        {
            return None;
        }
        let options = options
            .iter()
            .map(literal_word_text)
            .collect::<Option<Vec<_>>>()?;
        let has = |flag: &str| options.iter().any(|option| option == flag);
        if !has("--name-only")
            || !has("--diff-filter=U")
            || !options.iter().all(|option| {
                matches!(
                    option.as_str(),
                    "--name-only" | "--diff-filter=U" | "--relative" | "-z"
                )
            })
        {
            return None;
        }
        Some(StdinValue {
            unpacked_from_files: false,
            spelled: false,
            captured_file: None,
            piped: true,
            file: None,
            word: Word::new(vec![WordPart::Unknown]),
            paths: Some(PrintedPaths {
                paths: vec![Word::unmerged_git_path(
                    cwd,
                    has("--relative"),
                    "preserved",
                    cmd.span.start,
                )],
                delimiter: if has("-z") {
                    PrintedPathDelimiter::Nul
                } else {
                    PrintedPathDelimiter::Newline
                },
                condition: None,
                under: None,
                filtered: false,
            }),
            provenance: vec![self.span_node(builder, cmd.span)],
        })
    }

    /// Walk compound pipeline stages. A command pipeline piped into a
    /// compound command runs like a process substitution: its output is the
    /// channel the compound command's body reads on stdin.
    pub(super) fn walk_compound_pipeline(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        stages: &[ShellItem],
        force_conditional: bool,
        walk_depth: u32,
    ) {
        fn inner(stage: &ShellItem) -> Option<&ShellItem> {
            match stage {
                ShellItem::Group {
                    kind: ShellGroupKind::Subshell,
                    items,
                } => items.first().filter(|_| items.len() == 1),
                _ => None,
            }
        }
        let mut feed = None;
        let mut outer_stdin = env.stdin.take();
        for (index, stage) in stages.iter().enumerate() {
            let producer = inner(stage);
            let feeds_compound = matches!(producer, Some(ShellItem::Pipeline { .. }))
                && matches!(
                    stages.get(index + 1).and_then(inner),
                    Some(
                        ShellItem::Group { .. }
                            | ShellItem::For { .. }
                            | ShellItem::Alternatives { .. }
                    )
                );
            if feeds_compound
                && let Some(span) = parse::shell_items_span(std::slice::from_ref(stage))
                && let source = &self.source[span.start as usize..span.end as usize]
                && let Some(channel) = self.defer_process(builder, env, source, span)
            {
                if let Some(process) = env.deferred.last_mut() {
                    process.pipeline_stage = Some(index);
                }
                // The producer is analyzed after its consumer, so text it is
                // known to write is handed over as the consumer's stdin now.
                let modeled = match producer {
                    Some(ShellItem::Pipeline { cmds, .. }) => match cmds.as_slice() {
                        [cmd] => self
                            .git_unmerged_stdout(builder, env, cmd)
                            .or_else(|| self.piped_function_output(builder, env, cmd)),
                        _ => None,
                    },
                    _ => None,
                };
                let written = modeled
                    .or_else(|| {
                        let printed_paths = self.printed_paths_process_output(env, source);
                        match (self.literal_process_output(env, source), printed_paths) {
                            (Some((word, spelled)), paths) => Some(StdinValue {
                                unpacked_from_files: false,
                                spelled,
                                captured_file: None,
                                paths,
                                piped: true,
                                file: None,
                                word,
                                provenance: vec![self.span_node(builder, span)],
                            }),
                            (None, Some(paths)) => Some(StdinValue::piped_paths(
                                paths,
                                self.span_node(builder, span),
                            )),
                            (None, None) => None,
                        }
                    })
                    // `cat FILE` writes the file's bytes unchanged, which the
                    // consumer reads as it would from `< FILE`.
                    .or_else(|| {
                        Some(StdinValue {
                            unpacked_from_files: false,
                            spelled: false,
                            captured_file: None,
                            paths: None,
                            piped: true,
                            file: Some(StdinFile::new(
                                Box::new(Word::literal(captured_file_path(env, source)?)),
                                None,
                            )),
                            word: Word::new(vec![WordPart::Unknown]),
                            provenance: vec![self.span_node(builder, span)],
                        })
                    });
                feed = Some((channel, written));
                continue;
            }
            let fed = feed.take();
            // Only the first stage reads the stdin the pipeline started with.
            env.stdin = match &fed {
                Some((_, written)) => written.clone(),
                None if index == 0 => outer_stdin.take(),
                None => None,
            };
            if let Some((channel, _)) = &fed {
                let channel = *channel;
                env.redirections.push(crate::flow::Redirection {
                    role: crate::flow::RedirRole::Channel {
                        stage: channel,
                        read: true,
                        write: false,
                    },
                    fd: Descriptor::Number(0),
                    dup: None,
                    both: false,
                    read_effect: None,
                    write_effect: None,
                    alternative_reads: (0, 0),
                    alternative_writes: (0, 0),
                });
            }
            builder.push_pipeline_stage(index);
            self.walk(
                builder,
                env,
                std::slice::from_ref(stage),
                force_conditional,
                walk_depth,
            );
            builder.pop_pipeline_stage();
            env.stdin = None;
            if fed.is_some() {
                env.redirections.pop();
            }
        }
    }

    /// A pipeline item, followed in its list by `next_item`: each command's
    /// effects, then the flows between its stages. Kept out of line:
    /// `walk_items` recurses once per nested group, so its frame size bounds
    /// nesting.
    #[inline(never)]
    pub(super) fn walk_pipeline(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        item: &ShellItem,
        next_item: Option<&ShellItem>,
        selected: Option<bool>,
        force_conditional: bool,
    ) -> Option<(Termination, u32)> {
        let ShellItem::Pipeline {
            cmds,
            conditional,
            short_circuit,
        } = item
        else {
            return None;
        };
        // All stages inherit the same directory as each other. Walk them
        // together for each possible cwd so their pipe stays a single flow.
        if cmds.len() > 1
            && !env.keeps_last_pipeline_stage()
            && !self.structural_saturated(builder, env)
            && let Some(ResourceExpr::Union { alternatives }) = &env.cwd_resource
            && crate::paths::directory_alternatives(alternatives)
        {
            let span = super::lex::ShellSpan {
                start: cmds.first().unwrap().span.start,
                end: cmds.last().unwrap().span.end,
            };
            for (arm, resource) in alternatives.iter().enumerate() {
                if !self.charge(
                    builder,
                    1,
                    env.vars.len() as u64 * crate::limits::NODE_BYTES,
                    span,
                ) {
                    break;
                }
                let mut child = Box::new(env.clone());
                child.select_directory_resource(resource.clone());
                builder.push_condition(self.directory_arm_condition(
                    builder,
                    env,
                    resource,
                    span,
                    arm,
                    alternatives.len(),
                ));
                self.walk_pipeline(
                    builder,
                    &mut child,
                    item,
                    next_item,
                    selected,
                    force_conditional,
                );
                builder.pop_condition();
            }
            env.stdin = None;
            env.status = None;
            env.pid_output.disable();
            return None;
        }
        let (conditional, short_circuit) = (*conditional, *short_circuit);
        let guarded = conditional && selected != Some(true);
        let cond = guarded || force_conditional;
        // Reaching a later && operand establishes the earlier operands' writes,
        // including the bytes a copy made before a script is launched.
        let source_conditions = builder.enter_source_read_conditions(&env.chain_held);
        if guarded {
            let condition = short_circuit
                .map(|(span, polarity)| {
                    self.source_condition(
                        builder,
                        effinterp_proto::ByteSpan {
                            start: span.start,
                            end: span.end,
                        },
                        effinterp_proto::ConditionKind::ShortCircuit,
                        u32::from(!polarity),
                        2,
                        true,
                        true,
                    )
                })
                .unwrap_or(effinterp_proto::Condition::Widened);
            builder.push_condition(condition);
        }
        let pipeline = cmds.len() > 1;
        let short_circuit_operand = conditional
            || matches!(
                next_item,
                Some(ShellItem::Pipeline {
                    conditional: true,
                    ..
                }) | Some(ShellItem::Group {
                    kind: ShellGroupKind::ShortCircuit(_),
                    ..
                })
            );
        let mut specs = Vec::with_capacity(cmds.len());
        let mut termination = None;
        let mut piped_stdin = env.stdin.take();
        // The operand values `echo` and `printf` wrote into the pipe so far.
        let mut piped_values = PipedValues::default();
        for (position, cmd) in cmds.iter().enumerate() {
            let inherited_count = env.redirections.len();
            let mut inherited_redirs = env.redirections.clone();
            let eff_start = builder.effects_len() as u32;
            // The final stage runs in the current shell only when lastpipe
            // is on and job control is off.
            let persist =
                !pipeline || env.keeps_last_pipeline_stage() && position + 1 == cmds.len();
            // A `find` of literal words, quoted or not (`-name "*.pyc"`),
            // piped straight into tar or `xargs`, which `sudo` may run, or
            // printing as the last stage to the shell's own stdout, which a
            // loop being walked reads item by item; the find model decides
            // which expressions print paths it can name, and what the
            // command xargs runs is passed.
            let previous_paths = builder.stdout_paths_consumer.take();
            let find = cmd.words.first().and_then(parse::unquoted_literal_text);
            let absolute_system_find =
                matches!(find.as_deref(), Some("/bin/find" | "/usr/bin/find"));
            if find.as_deref().is_some_and(|find| {
                (absolute_system_find || crate::models::utility_base(find) == "find")
                    && !env.functions.contains_key(find)
                    && !env.aliases.contains_key(find)
            }) && cmd
                .words
                .iter()
                .all(|word| literal_word_text(word).is_some())
                && cmd.redirs.is_empty()
                && !env.functions.contains_key("sudo")
                && !env.aliases.contains_key("sudo")
            {
                // The consumer of a stage piped into the next one.
                let piped_consumer = |next: &ShellSimpleCommand| {
                    // Quoted literals count, as `-d '\0'` spells NUL.
                    let words = next
                        .words
                        .iter()
                        .map(literal_word_text)
                        .collect::<Option<Vec<_>>>()?;
                    let head = words.first()?;
                    if !next.redirs.is_empty()
                        || env.functions.contains_key(head)
                        || env.aliases.contains_key(head)
                    {
                        return None;
                    }
                    if matches!(head.rsplit('/').next(), Some("tar" | "gtar" | "bsdtar")) {
                        return Some(crate::models::PrintedPathConsumer::Tar);
                    }
                    if absolute_system_find {
                        return None;
                    }
                    // A bare `sudo` hands its stdin to the command it runs.
                    let xargs = match words.as_slice() {
                        [sudo, xargs @ ..] if sudo == "sudo" => xargs,
                        words => words,
                    };
                    let name = xargs.first()?;
                    if crate::models::utility_base(name) != "xargs"
                        || env.functions.contains_key(name)
                        || env.aliases.contains_key(name)
                    {
                        return None;
                    }
                    crate::models::xargs_printed_path_consumer(
                        &xargs.iter().cloned().map(Word::literal).collect::<Vec<_>>(),
                        self.nest
                            .context
                            .filter(|_| builder.is_host_realm())
                            .map_or(effinterp_proto::OsDialect::Unknown, |context| {
                                context.os_dialect
                            }),
                    )
                    .map(crate::models::PrintedPathConsumer::Xargs)
                };
                builder.stdout_paths_consumer = match cmds.get(position + 1) {
                    None => previous_paths.clone().filter(|consumer| {
                        matches!(
                            consumer,
                            crate::models::PrintedPathConsumer::LoopItems { .. }
                        ) && env.redirections.iter().all(|redirection| {
                            redirection.dup.is_none()
                                && matches!(redirection.role,
                                    crate::flow::RedirRole::Inherited(fd) if fd == redirection.fd)
                        })
                    }),
                    Some(next) if env.redirections.is_empty() => piped_consumer(next),
                    Some(_) => None,
                };
            } else if cmds.get(position + 1).is_none()
                && cmd.redirs.is_empty()
                && matches!(
                    previous_paths,
                    Some(crate::models::PrintedPathConsumer::LoopItems {
                        from_read: true,
                        ..
                    })
                )
            {
                builder.stdout_paths_consumer = previous_paths.clone();
            }
            // A stage in its own subshell keeps the parent's `$$`.
            let pid_is_own = env.pid_is_own;
            env.pid_is_own &= persist;
            if pipeline {
                builder.push_pipeline_stage(position);
            }
            let jobs = (!persist).then(|| std::mem::take(&mut env.jobs));
            let outcome = self.eval_simple_command(
                builder,
                env,
                cmd,
                persist,
                cond,
                guarded,
                piped_stdin.take(),
                position + 1 != cmds.len(),
            );
            if pipeline {
                builder.pop_pipeline_stage();
            }
            env.pid_is_own = pid_is_own;
            if let Some(jobs) = jobs {
                env.jobs = jobs;
            }
            builder.stdout_paths_consumer = previous_paths;
            inherited_redirs.extend(
                env.redirections[inherited_count..]
                    .iter()
                    .filter(|redir| matches!(redir.role, crate::flow::RedirRole::Channel { .. }))
                    .cloned(),
            );
            let status = if !pipeline
                && cmd.redirs.is_empty()
                && !self.source[cmd.span.start as usize..]
                    .trim_start()
                    .starts_with('!')
                && !outcome
                    .name
                    .as_ref()
                    .is_some_and(|name| env.may_redefine(name))
            {
                match outcome.name.as_deref() {
                    Some("true" | ":") if cmd.assignments.is_empty() => Some(true),
                    Some("false" | "") if cmd.assignments.is_empty() => Some(false),
                    // `[` reaches here without a command name.
                    Some("test" | "[[") | None
                        if cmd
                            .words
                            .first()
                            .and_then(parse::unquoted_literal_text)
                            .is_some_and(|head| {
                                matches!(head.as_str(), "test" | "[" | "[[")
                                    && !env.may_redefine(&head)
                            }) =>
                    {
                        jobs::command_status(cmd)
                            .or_else(|| {
                                let name = jobs::variable_set_test_name(cmd)?;
                                // Only an established unset decides `-v`
                                // alike in every shell.
                                (!self.script_established_set(env, &name)?).then_some(false)
                            })
                            .or_else(|| {
                                self.test_operands_from_request(env, cmd).then_some(())?;
                                jobs::expanded_test_status(
                                    cmd,
                                    &outcome.words,
                                    &outcome.argument_producers,
                                )
                            })
                    }
                    None if cmd.words.is_empty()
                        && cmd.assignments.iter().all(|assign| {
                            literal_word_text(&assign.value).is_some()
                                && env
                                    .reference_target(&assign.name)
                                    .is_some_and(|target| !env.readonly.contains(&target))
                        }) =>
                    {
                        Some(true)
                    }
                    _ => None,
                }
            } else {
                None
            };
            // This is the status of the operand that ran. The list walker
            // retains the status and directory of paths that skipped it.
            let failed = std::mem::take(&mut env.cd_failed);
            let status = if !pipeline && failed {
                let negated = self.source[cmd.span.start as usize..]
                    .trim_start()
                    .starts_with('!');
                Some(negated)
            } else {
                status
            };
            env.status = status.filter(|_| !guarded);
            if !pipeline && env.directory_outcomes.is_none() && status.is_some() {
                env.directory_outcomes = Some(Box::new(
                    super::working_directory::DirectoryOutcomes::from_status(env, status),
                ));
            }
            if env.pid_output.active() {
                env.record_pid_output(builder, cmd, &outcome, pipeline || cond);
            }
            piped_stdin = outcome.stdout.or_else(|| {
                (position + 1 < cmds.len())
                    .then(|| {
                        if outcome.model_eligible {
                            self.git_unmerged_stdout(builder, env, cmd)
                        } else {
                            self.piped_function_output(builder, env, cmd)
                        }
                    })
                    .flatten()
            });
            // An explicit, literal exit or return ends the arm that ran.
            // A failed redirection or an uncertain invocation may still
            // leave that arm running, so retain it in those cases.
            let ends_alternative = conditional
                && short_circuit.is_some()
                && matches!(
                    outcome.terminates,
                    Some(Termination::Exit | Termination::Return)
                )
                && cmd.assignments.is_empty()
                && cmd.redirs.is_empty()
                && outcome.command_boundaries.is_empty()
                && !env.unread_source
                && !env.observes_later_bindings
                && cmd
                    .words
                    .first()
                    .and_then(parse::unquoted_literal_text)
                    .is_some_and(|name| {
                        matches!(name.as_str(), "exit" | "return")
                            && !env.may_redefine(&name)
                            && !env.unread_alias_names
                            && !env.unread_aliases.contains(&name)
                            && !env.uncertain_bindings.contains(&name)
                    })
                && match cmd.words.as_slice() {
                    [_] => true,
                    [_, status] => {
                        literal_word_text(status).is_some_and(|status| status.parse::<u8>().is_ok())
                    }
                    _ => false,
                };
            if !pipeline && (!short_circuit_operand || ends_alternative) {
                termination = outcome.terminates.map(|kind| (kind, cmd.span.end));
            }
            let eff_end = builder.effects_len() as u32;
            let span_node = self.span_node(builder, cmd.span);
            let redirs = outcome.redirs.flows;
            let model = outcome
                .model_eligible
                .then(|| {
                    self.nest
                        .stage_flow_model(builder, outcome.name.as_deref(), outcome.execution)
                })
                .flatten();
            let mut model_bindings = model
                .map(|model| model.causal_bindings(&outcome.words))
                .unwrap_or_default();
            if outcome.name.as_deref() == Some("read") {
                model_bindings.push(crate::models::ModelCausalBinding {
                    assurance: effinterp_proto::CausalAssurance::Conservative,
                    from: crate::models::ModelBindingEnd::Port(effinterp_proto::Port::Stdin),
                    to: crate::models::ModelBindingEnd::Effect {
                        operation: "environment.write".into(),
                        selection: effinterp_model_schema::EffectSelection::All,
                    },
                });
            }
            // A model also read without words it rejected binds what that
            // reading passes on and consumes as well.
            let reading =
                crate::exec::stage_reading_without(builder, &outcome.words, eff_start..eff_end);
            if let (Some(model), Some((words, _))) = (model, &reading) {
                model_bindings.extend(model.causal_bindings(words));
            }
            add_source_causal_binding(outcome.name.as_deref(), &mut model_bindings);
            let stdout_selections = model
                .map(|model| model.stdout_value_bindings(&outcome.words))
                .unwrap_or_default();
            // A model names the descriptor an operand of its own
            // grammar means; an operand already written as a
            // descriptor path names one by itself.
            let declared = model
                .map(|model| model.descriptor_operands(&outcome.words))
                .unwrap_or_default();
            let proc_filesystem = builder.proc_filesystem_here();
            let mut spec = crate::flow::StageSpec {
                name: outcome.name,
                descriptor_operands: outcome
                    .words
                    .iter()
                    .chain(declared.iter().map(|(_, path)| path))
                    .filter_map(|word| {
                        let resource =
                            crate::paths::resolve_fs_word_with_cwd(word, env.cwd_resource.clone());
                        let mut identity = resource.clone();
                        builder.follow_created_aliases(&mut identity);
                        let mut aliased = match &identity {
                            ResourceExpr::Concrete {
                                identity: ResourceIdentity::FsPath { path },
                            } => eval::redirection::descriptor_path(
                                &Word::literal(path.clone()),
                                env,
                                proc_filesystem,
                            ),
                            _ => None,
                        };
                        if aliased.is_none()
                            && let Some((mut source, suffix, provenance)) =
                                builder.archived_symlink_source(&identity)
                        {
                            let original = source.clone();
                            crate::models::common::follow_final_link(
                                builder,
                                &mut source,
                                &provenance,
                            );
                            if source != original
                                && let ResourceExpr::Concrete {
                                    identity: ResourceIdentity::FsPath { path },
                                } = source
                            {
                                aliased = eval::redirection::descriptor_path(
                                    &Word::literal(format!(
                                        "{}/{}",
                                        path.trim_end_matches('/'),
                                        suffix
                                    )),
                                    env,
                                    proc_filesystem,
                                );
                            }
                        }
                        eval::redirection::descriptor_path(word, env, proc_filesystem)
                            .or(aliased)
                            .map(|descriptor| (resource, descriptor))
                    })
                    .collect(),
                words: outcome.words,
                argument_producers: outcome.argument_producers,
                unquoted_substitutions: outcome.unquoted_substitutions,
                execution: outcome.execution,
                stdin_value: outcome
                    .stdin
                    .as_ref()
                    .is_some_and(|stdin| !stdin.piped && stdin.file.is_none()),
                effect_start: eff_start,
                effect_end: eff_end,
                redirs,
                inherited_redirs,
                span_node: Some(span_node),
                model_bindings,
                reading,
                stdout_selections,
                launches: Vec::new(),
            };
            spec.launches = self.stage_launches(builder, &spec);
            piped_values = mark_disclosed_environment_reads(
                builder,
                env,
                &spec,
                &outcome.stdin_producers,
                outcome.command_boundaries,
                position + 1 != cmds.len(),
                piped_values,
            );
            specs.push(spec);
        }
        crate::flow::settle_stdin_arguments(builder, &specs);
        for (channel, source) in crate::flow::channel_writers(builder, &specs, env.stdout_channel) {
            // Only a sole writer leaves its selection exact.
            env.channel_selections
                .borrow_mut()
                .entry(channel)
                .and_modify(|selection| *selection = None)
                .or_insert(source);
        }
        if pipeline
            || specs
                .first()
                .is_some_and(|spec| crate::flow::needs_single_stage(builder, spec))
        {
            crate::flow::build_pipeline(builder, specs);
        }
        if guarded {
            builder.pop_condition();
        }
        builder.leave_source_read_conditions(source_conditions);
        termination
    }
}

impl Shell<'_> {
    /// Whether every operand of a test is text the request itself wrote: a
    /// literal, a positional parameter, or a variable the script set on every
    /// path from an assignment that reads nothing but positional parameters.
    /// A variable from the environment, even one the host shows unset, may
    /// hold something else in the agent's shell, so a test of it, or of a
    /// copy of it (`X="$CI"`), is not decided. Positional parameters count
    /// only in the top-level shell before any function is defined, where no
    /// caller can have bound them to such a value (`f "$CI"`).
    fn test_operands_from_request(
        &self,
        env: &crate::shell::shell_env::ShellEnv,
        cmd: &crate::shell::parse::ShellSimpleCommand,
    ) -> bool {
        use crate::shell::lex::Seg;
        let top_level = self.depth == 0
            && env.active.is_empty()
            && env.functions.is_empty()
            && env.function_alternatives.is_empty();
        let from_request = |name: &str| {
            env.vars.get(name).is_some_and(|entry| {
                entry.script_set
                    && entry.value.is_some()
                    && self
                        .source
                        .get(entry.span.start as usize..entry.span.end as usize)
                        .and_then(|text| text.split_once(&format!("{name}=")))
                        .is_some_and(|(_, value)| {
                            value.match_indices('$').all(|(at, _)| {
                                top_level
                                    && value[at + 1..]
                                        .trim_start_matches('{')
                                        .starts_with(|c: char| c.is_ascii_digit())
                            }) && !value.contains('`')
                        })
            })
        };
        cmd.words.iter().skip(1).all(|word| {
            word.segs.iter().all(|segment| match segment {
                Seg::Literal { .. } => true,
                Seg::Positional { .. } => top_level,
                Seg::Env { name, .. } => from_request(name),
                Seg::Param {
                    name,
                    default: None,
                    transform: None,
                    unwalked_substitution: false,
                    ..
                } => from_request(name),
                _ => false,
            })
        })
    }
}

impl Shell<'_> {
    /// Each program a stage launched, when its head named a choice of
    /// programs and it launched more than one: the launch's argv as the
    /// execution graph holds it, the name its flow bindings follow and the
    /// bindings of the model that ran it (`PlanBuilder::launch_name`).
    fn stage_launches(
        &self,
        builder: &PlanBuilder,
        spec: &crate::flow::StageSpec,
    ) -> Vec<crate::flow::StageLaunch> {
        if spec.execution.is_some() {
            return Vec::new();
        }
        let executions = crate::flow::stage_executions(builder, spec);
        if executions.len() < 2 {
            return Vec::new();
        }
        let dialect = self.nest.os_dialect(builder);
        executions
            .into_iter()
            .filter_map(|execution| {
                let words: Vec<Word> = builder
                    .execution_at(execution)?
                    .argv
                    .iter()
                    .map(crate::nest::argument_word)
                    .collect();
                let model_bindings = builder
                    .launch_name(execution)
                    .and_then(|name| self.nest.catalog.find(name))
                    .map(|model| model.causal_bindings(&words))
                    .unwrap_or_default();
                Some(crate::flow::StageLaunch {
                    execution,
                    name: words
                        .first()
                        .and_then(|head| crate::flow::stage_program_name(head, dialect)),
                    words,
                    model_bindings,
                })
            })
            .collect()
    }
}
