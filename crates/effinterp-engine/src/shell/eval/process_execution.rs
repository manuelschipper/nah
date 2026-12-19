//! Process execution: a resolved argv run as an external program. The
//! command is analyzed by the shared exec frontend as a nested invocation and
//! its argument producers are wired to the effects it states; a structurally
//! saturated walk keeps only the command head (`record_process_exec`).

use crate::program_roles::{ProgramCapability, interpreter_mode};
use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    BoundaryClass, BoundaryReason, Effect, ExecutionNodeRef, Modality, Operation, PathPlatform,
    ProvenanceKind, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::exec::{UnresolvedHead, analyze_exec};
use crate::flow::Descriptor;
use crate::models::StdinValue;
use crate::nest::{SourceValueProducer, Transition, word_resource};
use crate::paths::process_identity_with_cwd;
use crate::shell::captured_file::{
    CapturedOperands, attached_capture, quoted_capture, stdin_after_assignments,
};
use crate::shell::lex::{RedirKind, Seg};
use crate::shell::parse::ShellSimpleCommand;
use crate::shell::saturation_memos::{CommandHeadKey, resource_key, word_key};
use crate::shell::shell_env::ShellEnv;
use crate::shell::{
    CapturedName, Converted, EFFECTLESS_BUILTINS, MAX_ARGV_VARIANTS, MAX_SATURATED_COMMAND_HEADS,
    MAX_SATURATED_UNRESOLVED_HEADS, RUNTIME_HOME_SELECTORS, Shell, converted_bytes, parse,
};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::redirection::descriptor_path;
use super::source_and_eval::note_launched_command;
use super::word_expansion::variable_expansion::variable_provenance_node;

impl Shell<'_> {
    /// Analyze `converted` as an external command whose head word is the
    /// program to run; `run_command` calls this once per candidate head. Returns
    /// the nested execution and whether one model was selected for it, which
    /// stage-level bindings need.
    fn run_command_with_head(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        converted: &[Converted],
        stdin: Option<&StdinValue>,
    ) -> (Option<ExecutionNodeRef>, bool) {
        // Exported branch values select separate invocations. Only an exhaustive
        // set of exclusive arms can replace the unresolved environment value.
        let choices = env
            .exported
            .iter()
            .filter_map(|name| env.vars.get(name))
            .find(|entry| !entry.nameref && entry.value.is_none() && !entry.branches.is_empty())
            .map(|entry| entry.branches.clone());
        if let Some(choices) = choices
            && let effinterp_proto::Condition::Atom { atom } = &choices[0].condition
            && choices.len() == atom.arms as usize
            && env.exported.iter().filter_map(|name| env.vars.get(name))
                .filter(|entry| !entry.nameref && entry.value.is_none() && !entry.branches.is_empty())
                .all(|entry| entry.branches.len() == choices.len() && entry.branches.iter().all(|branch| {
                    matches!(&branch.condition, effinterp_proto::Condition::Atom { atom: other } if other.origin == atom.origin)
                }))
            && choices.len() as u64 <= self.nest.limits.max_value_cardinality
        {
            for choice in choices {
                let condition = choice.condition;
                if !self.charge(builder, 1, env.vars.len() as u64 * crate::limits::NODE_BYTES, cmd.span) {
                    break;
                }
                let mut child = self.child_env(env);
                child.pid_is_own = env.pid_is_own;
                child.restrict_directory(&condition, self.nest.limits);
                for name in &env.exported {
                    if let Some(entry) = child.vars.get_mut(name)
                        && entry.value.is_none()
                        && let Some(branch) = entry.branches.iter().find(|branch| branch.condition == condition)
                    {
                        entry.value = Some(branch.value.clone());
                        entry.span = branch.span;
                        entry.node = None;
                        entry.antecedents = branch.antecedents.clone();
                        entry.producers = branch.producers.clone();
                        entry.producers_condition = None;
                        entry.earlier_producers.clear();
                    }
                }
                builder.push_bound_condition(condition);
                self.run_command_with_head(builder, &mut child, cmd, converted, stdin);
                builder.pop_condition();
            }
            return (None, false);
        }
        // A conditional PATH binding can select a written executable on the
        // path where the assignment ran. Keep the unresolved alternative too
        // unless the current chain establishes the assignment.
        if let Some(entry) = env.vars.get("PATH")
            && entry.value.is_none()
            && !entry.branches.is_empty()
        {
            let current = effinterp_proto::Condition::compose(
                builder.current_condition().iter().chain(&env.chain_held),
            );
            let selected = entry.branches.iter().find(|branch| {
                current.as_ref().is_some_and(|current| {
                    crate::shell::observed_producers::condition_implies(current, &branch.condition)
                })
            });
            let definite = selected.is_some();
            let choices =
                selected.map_or_else(|| entry.branches.clone(), |branch| vec![branch.clone()]);
            for branch in choices {
                if !self.charge(
                    builder,
                    1,
                    env.vars.len() as u64 * crate::limits::NODE_BYTES,
                    cmd.span,
                ) {
                    break;
                }
                let mut child = self.child_env(env);
                child.restrict_directory(&branch.condition, self.nest.limits);
                let entry = child.vars.get_mut("PATH").unwrap();
                entry.value = Some(branch.value);
                entry.branches.clear();
                let previous = builder.enter_source_read_conditions(&branch.held_conditions);
                builder.push_bound_condition(branch.condition);
                self.run_command_with_head(builder, &mut child, cmd, converted, stdin);
                builder.pop_condition();
                builder.leave_source_read_conditions(previous);
            }
            if !definite {
                let mut child = self.child_env(env);
                child.vars.get_mut("PATH").unwrap().branches.clear();
                self.run_command_with_head(builder, &mut child, cmd, converted, stdin);
            }
            return (None, false);
        }
        // File and repository discovery need a concrete process cwd, as do
        // models that resolve a relative operand through host observations.
        if let Some(ResourceExpr::Union { alternatives }) = &env.cwd_resource
            && crate::paths::directory_alternatives(alternatives)
            && !self.structural_saturated(builder, env)
        {
            let arms = alternatives.len();
            let mut model_eligible = true;
            for (arm, resource) in alternatives.iter().enumerate() {
                if !self.charge(
                    builder,
                    1,
                    env.vars.len() as u64 * crate::limits::NODE_BYTES,
                    cmd.span,
                ) {
                    model_eligible = false;
                    break;
                }
                let mut child = self.child_env(env);
                child.pid_is_own = env.pid_is_own;
                child.select_directory_resource(resource.clone());
                let stdin = stdin.cloned().map(|mut stdin| {
                    if let Some(file) = &mut stdin.file {
                        file.select_directory(resource);
                    }
                    stdin
                });
                builder.push_condition(
                    self.directory_arm_condition(builder, env, resource, cmd.span, arm, arms),
                );
                let (_, modeled) =
                    self.run_command_with_head(builder, &mut child, cmd, converted, stdin.as_ref());
                builder.pop_condition();
                model_eligible &= modeled;
            }
            // The same model may bind the stage's effects even though it has
            // several mutually exclusive executions.
            return (None, model_eligible);
        }
        let span_node = self.span_node(builder, cmd.span);
        let mut antecedents = vec![span_node];
        // The shell does not wait for a background job at its end, so the
        // command may still run once the call returns.
        if env.background_depth > 0 {
            antecedents.push(builder.node(
                ProvenanceKind::ModelApplication {
                    model: crate::DETACHED_LAUNCH_MODEL.to_string(),
                },
                &[span_node],
            ));
        }
        if builder.waited() {
            antecedents.push(builder.delayed_launch());
        }
        let tracks_host_context = self.nest.tracks_host_context_environment();
        if !tracks_host_context {
            for c in converted {
                antecedents.extend(&c.assign_nodes);
            }
        }
        let mut process_antecedents = antecedents.clone();
        if tracks_host_context {
            for converted in converted {
                process_antecedents.extend(&converted.assign_nodes);
            }
            process_antecedents.extend(env.cwd_node);
        }
        let mut words: Vec<Word> = converted
            .iter()
            .map(|converted| {
                let mut word = converted.word.clone();
                word.depends_on_absence |=
                    builder.value_depends_on_absence(&converted.assign_nodes);
                word.blank_unestablished = word.blank_text()
                    && !cmd
                        .words
                        .iter()
                        .find(|token| token.span == converted.span)
                        .is_some_and(|token| env.spells_word_text(token));
                word
            })
            .collect();
        // A token that expanded to no field, unless the call spelled it so,
        // may be a word in the agent's shell: mark the word before it.
        for token in &cmd.words {
            if !converted
                .iter()
                .any(|converted| converted.span == token.span)
                && !env.spells_word_text(token)
                && let Some(before) = converted
                    .iter()
                    .rposition(|converted| converted.span.end <= token.span.start)
            {
                words[before].followed_by_vanished = true;
            }
        }
        let display_argv: Vec<String> = converted.iter().map(|c| c.raw.clone()).collect();
        if self.structural_saturated(builder, env) {
            // The structural limit stops nested model work, not the command
            // head already recovered from this source walk.
            self.record_process_exec(builder, env, &words, process_antecedents);
            return (None, false);
        }
        let mut environment = BTreeMap::new();
        let mut environment_nodes = BTreeMap::new();
        let mut environment_unsets = env.unexported.clone();
        let mut environment_concealed = BTreeSet::new();
        for name in env.exported.clone() {
            // An export that may not have run leaves the name possibly absent
            // from the launch's environment.
            let export_holds = env.export_holds(builder, &name);
            let Some(entry) = env.vars.get_mut(&name) else {
                continue;
            };
            // A concealed captured name (`export X=$(which rm)`) keeps its
            // concealment when the child shell imports the exported value.
            if entry.captured_name != CapturedName::Visible {
                environment_concealed.insert(name.clone());
            }
            // An exported name is set even when its value is unknown
            // (`export X="$(cat f)"`, a `read` into it, an unresolved value
            // imported from a parent shell). `None` is reserved for the
            // unsets recorded below.
            let value = entry
                .literal_in_condition(builder, &env.chain_held)
                .map(|value| ResourceExpr::Literal {
                    value: value.to_string(),
                })
                .or_else(|| {
                    entry
                        .observed_word(builder, &env.chain_held)
                        .map(word_resource)
                })
                .filter(|_| export_holds)
                .unwrap_or_else(|| {
                    let mut alternatives = vec![unresolved_resource("value")];
                    alternatives.extend(
                        entry
                            .may
                            .iter()
                            .cloned()
                            .map(|value| ResourceExpr::Literal { value }),
                    );
                    if alternatives.len() == 1 {
                        alternatives.pop().unwrap()
                    } else {
                        ResourceExpr::Union { alternatives }
                    }
                });
            let value = unread_source_environment_value(
                builder.path_platform(),
                env.unread_source,
                value,
                &entry.may,
            );
            environment.insert(name.clone(), Some(value));
            environment_nodes.insert(
                name,
                variable_provenance_node(builder, self.scope, entry, &env.chain_held),
            );
        }
        for name in &env.exported_functions {
            let Some(entry) = env.functions.get(name) else {
                continue;
            };
            let environment_name = format!("BASH_FUNC_{name}%%");
            environment.insert(
                environment_name.clone(),
                Some(ResourceExpr::Literal {
                    value: entry.export_value.clone(),
                }),
            );
            if let Some(node) = env
                .exported_function_nodes
                .get(name)
                .copied()
                .or(entry.scope)
            {
                environment_nodes.insert(environment_name.clone(), node);
            }
            environment_unsets.remove(&environment_name);
        }
        for (name, node) in &env.unexported_function_nodes {
            let environment_name = format!("BASH_FUNC_{name}%%");
            environment.insert(environment_name.clone(), None);
            environment_nodes.insert(environment_name.clone(), *node);
            environment_unsets.insert(environment_name);
        }
        for name in &env.unexported {
            environment.insert(name.clone(), None);
            if let Some(node) = env.unexported_nodes.get(name).copied() {
                environment_nodes.insert(name.clone(), node);
            } else if let Some(entry) = env.vars.get_mut(name) {
                environment_nodes.insert(
                    name.clone(),
                    variable_provenance_node(builder, self.scope, entry, &env.chain_held),
                );
            }
        }
        let mut assigned_command_search_path = None;
        let assignments_from = builder.source_write_count();
        for assignment in &cmd.assignments {
            let value = self.convert_word(builder, env, &assignment.value, false, true);
            let concealed = value.captured_name != CapturedName::Visible;
            let mut assignment_antecedents = self.scope.iter().copied().collect::<Vec<_>>();
            assignment_antecedents.extend(&value.assign_nodes);
            let node = builder.node(
                ProvenanceKind::SourceSpan {
                    start: assignment.span.start,
                    end: assignment.span.end,
                },
                &assignment_antecedents,
            );
            builder.register_environment_value_producers(node, &value.producers);
            // A prefix assignment through a nameref names the target variable.
            let name = env
                .reference_target(&assignment.name)
                .unwrap_or_else(|| assignment.name.clone());
            crate::flow::observe_shell_values(
                builder,
                effinterp_proto::Port::Property(name.clone()),
                value.producers.iter(),
            );
            let value = word_resource(&value.word);
            self.nest.forget_environment_case_variants(
                &name,
                &mut environment,
                &mut environment_nodes,
                &mut environment_unsets,
                &mut environment_concealed,
            );
            environment.insert(name.clone(), Some(value.clone()));
            environment_nodes.insert(name.clone(), node);
            environment_unsets.remove(&name);
            // The prefix value defines the child's name: a concealed capture
            // (`X=$(which rm) sh -c …`) marks it, a transparent value clears an
            // inherited mark (`X=ls sh -c …`).
            if concealed {
                environment_concealed.insert(name.clone());
            } else {
                environment_concealed.remove(&name);
            }
            if name == "PATH" {
                assigned_command_search_path = Some(value);
            }
        }
        let recaptured = stdin_after_assignments(stdin, assignments_from, self.nest, builder);
        let stdin = recaptured.as_ref().or(stdin);
        // After the prefix assignments: bash rejects one to a readonly name
        // and still runs the command, and what is readonly is not known here.
        if env.runtime_homes_unknown {
            for name in RUNTIME_HOME_SELECTORS {
                // `HOME` is how a later shell or interpreter expands `~` and
                // `$HOME`. Replacing it makes a delete of Nah's own files, or
                // a secrets read, look like an unknown path. A launch whose
                // own `HOME` value is unresolved still reaches the
                // relocated-home check through that value.
                if name == "HOME" {
                    continue;
                }
                environment.insert(name.to_string(), Some(unresolved_resource("value")));
                environment_unsets.remove(name);
            }
        }
        if let Some(Some(home)) = environment.get_mut("HOME") {
            *home =
                word_resource(&self.home_alternatives(builder, crate::nest::argument_word(home)));
        }
        let command_search_path = assigned_command_search_path
            .or_else(|| {
                if env.unset.contains("PATH") {
                    Some(unresolved_resource("value"))
                } else {
                    env.vars.get_mut("PATH").map(|entry| {
                        entry
                            .value
                            .clone()
                            .map(|value| ResourceExpr::Literal { value })
                            .or_else(|| {
                                entry
                                    .observed_word(builder, &env.chain_held)
                                    .map(word_resource)
                            })
                            .unwrap_or(unresolved_resource("value"))
                    })
                }
            })
            .or_else(|| {
                // Unread sourced code could have changed the search path. Keep
                // the unsearched basename effects of an unknown ambient PATH,
                // but do not let a cache-only observation certify this lookup.
                env.unread_source
                    .then(crate::exec::host_configured_search_path)
            });
        let Some(frame) = self.nest.begin(
            builder,
            Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                .exec_cwd(env.cwd.as_deref())
                .execute_umask_uncertain(env.execute_umask_uncertain)
                .cwd(env.cwd_resource.clone(), env.cwd_node)
                .stdin(stdin)
                .environment(environment, environment_nodes, environment_unsets)
                .environment_concealed(environment_concealed)
                .display_argv(&display_argv),
            &antecedents,
            self.depth,
        ) else {
            self.record_process_exec(builder, env, &words, process_antecedents);
            return (None, false);
        };
        let (nested_node, execution) = (frame.scope, frame.execution);
        let eff_start = builder.effects_len();
        let argv_union_groups: Vec<_> = converted
            .iter()
            .map(|converted| {
                matches!(converted.word.parts.as_slice(), [WordPart::Union(_)])
                    .then(|| converted.assign_nodes.last().copied())
                    .flatten()
            })
            .collect();
        let retain_script_spelling = words
            .first()
            .and_then(Word::as_literal)
            .is_some_and(|name| {
                let name = name.rsplit('/').next().unwrap();
                name == "sed"
                    || interpreter_mode(name, ProgramCapability::RetainsScriptSpelling).is_some()
            });
        let argument_source_values = converted
            .iter()
            .map(|converted| {
                cmd.words
                    .iter()
                    .find(|token| token.span == converted.span)
                    .map_or_else(Vec::new, |token| {
                        self.argument_source_values(builder, token, converted)
                    })
            })
            .collect::<Vec<_>>();
        builder.register_launch_argument_source_values(execution, argument_source_values.clone());
        let argv_provenance = (tracks_host_context
            || retain_script_spelling
            || argument_source_values
                .iter()
                .any(|values| !values.is_empty())
            || converted.iter().any(|value| {
                !value.producers.is_empty() && crate::models::assignment(&value.word).is_some()
            }))
        .then(|| {
            converted
                .iter()
                .zip(&argument_source_values)
                .map(|(converted, source_values)| {
                    let mut provenance = converted.assign_nodes.clone();
                    let mut value_node = None;
                    if retain_script_spelling
                        && let Some(token) =
                            cmd.words.iter().find(|token| token.span == converted.span)
                        && super::command_substitution::spelled_text(token)
                            .is_some_and(|text| converted.word.as_literal() == Some(&text))
                    {
                        let node = self.span_node(builder, converted.span);
                        if builder.mark_request_computation(node) {
                            provenance.push(node);
                        }
                    }
                    if !converted.producers.is_empty()
                        && (retain_script_spelling
                            || crate::models::assignment(&converted.word).is_some())
                    {
                        let node = self.span_node(builder, converted.span);
                        builder.register_environment_value_producers(node, &converted.producers);
                        value_node = Some(node);
                        provenance.push(node);
                    }
                    if !source_values.is_empty() {
                        let node =
                            value_node.unwrap_or_else(|| self.span_node(builder, converted.span));
                        builder.register_argument_source_values(node, source_values);
                        if !provenance.contains(&node) {
                            provenance.push(node);
                        }
                    }
                    provenance
                })
                .collect::<Vec<_>>()
        });
        // A program opening `/dev/fd/N` reads the bytes this shell left open
        // on N, such as an `exec N<<<...` here-string or the output of a
        // `<(...)` operand. The command's own redirection of N replaces
        // that: a quoted `N<<<text` supplies its text, and any other leaves
        // the bytes unknown.
        let descriptor_sources = converted
            .iter()
            // An option may take the path attached, as `--input=/dev/fd/3`.
            .flat_map(|word| {
                let attached = word.word.split_assignment().map(|(_, value)| value);
                let descriptor = word
                    .word
                    .literal_prefix()
                    .find("/dev/fd/")
                    .filter(|start| *start > 0)
                    .map(|start| {
                        let mut parts = word.word.parts.clone();
                        parts[0] =
                            WordPart::Literal(word.word.literal_prefix()[start..].to_string());
                        Word::new(parts)
                    });
                std::iter::once(word.word.clone())
                    .chain(attached)
                    .chain(descriptor)
            })
            .chain(
                builder
                    .execution_environment(execution)
                    .into_values()
                    .flatten()
                    .map(|value| crate::nest::argument_word(&value)),
            )
            .filter_map(|word| {
                let descriptor = descriptor_path(&word, env, builder.proc_filesystem_here())?;
                let own = cmd.redirs.iter().rev().find(|redir| {
                    redir.named_fd.is_none() && redir.fd.map(Descriptor::Number) == Some(descriptor)
                });
                let content = match own {
                    Some(redir) if redir.kind == RedirKind::HereString => {
                        let target = redir.target.as_ref()?;
                        let text = parse::command_name_text(target).or_else(|| {
                            self.fixed_word_text(
                                env,
                                target,
                                crate::shell::WordExpansions::HERE_STRING,
                            )
                        })?;
                        Word::literal(format!("{text}\n"))
                    }
                    Some(_) => return None,
                    None => env.descriptors.get(&descriptor)?.clone(),
                };
                Some((word, content))
            })
            .collect();
        let descriptor_sources = self
            .nest
            .budget
            .replace_descriptor_sources(descriptor_sources);
        // An operand spelled `"$(cat FILE)"` holds FILE's bytes, which a model
        // that runs the operand as code (`sh -c`) or as a script name takes.
        let operands = converted
            .iter()
            .enumerate()
            .filter_map(|(index, word)| {
                let tok = cmd.words.iter().find(|tok| tok.span == word.span)?;
                Some((index, quoted_capture(env, &tok.segs, word.expanded_writes)?))
            })
            .collect::<BTreeMap<_, _>>();
        let attached = converted
            .iter()
            .enumerate()
            .filter_map(|(index, word)| {
                let tok = cmd.words.iter().find(|tok| tok.span == word.span)?;
                Some((
                    index,
                    attached_capture(env, &tok.segs, word.expanded_writes)?,
                ))
            })
            .collect::<BTreeMap<_, _>>();
        let request_computations = converted
            .iter()
            .enumerate()
            .filter_map(|(index, word)| {
                Some((index, builder.request_computation(&word.assign_nodes)?))
            })
            .collect::<BTreeMap<_, _>>();
        let fixed_fields = converted
            .iter()
            .enumerate()
            .filter_map(|(index, field)| {
                if field.word.as_literal().is_some()
                    || field
                        .word
                        .parts
                        .iter()
                        .any(|part| matches!(part, WordPart::Glob(_) | WordPart::Union(_)))
                {
                    return None;
                }
                let token = cmd.words.iter().find(|token| token.span == field.span)?;
                token
                    .segs
                    .iter()
                    .all(|seg| {
                        matches!(
                            seg,
                            Seg::Literal { .. }
                                | Seg::Env { quoted: true, .. }
                                | Seg::CommandSub { quoted: true, .. }
                        )
                    })
                    .then_some(index)
            })
            .collect::<BTreeSet<_>>();
        let captured_operands = self
            .nest
            .budget
            .replace_captured_operands(CapturedOperands {
                argv: if operands.is_empty()
                    && request_computations.is_empty()
                    && attached.is_empty()
                    && fixed_fields.is_empty()
                {
                    Vec::new()
                } else {
                    words.clone()
                },
                operands,
                request_computations,
                attached,
                fixed_fields,
            });
        // A shell this command starts inherits a PWD that `cd` resolved.
        let physical_cwd = self.nest.physical_cwd.replace(env.physical_depth.is_some());
        let background_followup = self
            .nest
            .shell_background_followup
            .replace(std::rc::Rc::clone(&env.background_followup));
        let model_eligible = analyze_exec(
            builder,
            self.nest,
            &words,
            stdin,
            if !converted[0].unresolved_default_override
                && converted[0].alts.is_empty()
                && cmd.words.first().is_some_and(|word| {
                    matches!(
                        word.segs.as_slice(),
                        [Seg::Env { .. }] | [Seg::Positional { .. }]
                    ) || matches!(word.segs.as_slice(), [Seg::Param { default: Some(default), quoted: false, .. }]
                        if default.word.is_empty() && !default.assign)
                })
            {
                UnresolvedHead::LikelyWrapper {
                    condition: self.source_condition(
                        builder,
                        effinterp_proto::ByteSpan {
                            start: converted[0].span.start,
                            end: converted[0].span.end,
                        },
                        effinterp_proto::ConditionKind::UnresolvedExecution,
                        0,
                        2,
                        false,
                        false,
                    ),
                }
            } else {
                UnresolvedHead::Opaque
            },
            Some(&argv_union_groups),
            argv_provenance.as_deref(),
            env.cwd.as_deref(),
            env.runtime_cwd.as_deref(),
            command_search_path,
            true,
            crate::exec::WindowsSearchShell::Bash,
            false,
            Some(nested_node),
            env.cwd_node,
            self.depth + 1,
        );
        self.nest.physical_cwd.set(physical_cwd);
        self.nest
            .shell_background_followup
            .replace(background_followup);
        self.nest
            .budget
            .replace_descriptor_sources(descriptor_sources);
        self.nest
            .budget
            .replace_captured_operands(captured_operands);
        if cmd
            .words
            .first()
            .and_then(parse::command_name_text)
            .as_deref()
            == Some("exec")
        {
            self.exec_self_reread(builder, env, cmd, converted, nested_node);
        }
        let eff_end = builder.effects_len();
        self.wire_arg_producers(
            builder,
            cmd.span,
            Some(execution),
            converted,
            eff_start,
            eff_end,
        );
        frame.end(builder);
        (Some(execution), model_eligible)
    }

    /// Exact bytes of one argv word that came from an environment value or
    /// from source a parent frontend had already expanded. These ranges are
    /// captured before wrappers or command-local assignments change the
    /// environment visible to the child.
    fn argument_source_values(
        &self,
        builder: &mut PlanBuilder,
        token: &crate::shell::lex::WordTok,
        converted: &Converted,
    ) -> Vec<SourceValueProducer> {
        let Some(raw) = converted.word.as_literal() else {
            return Vec::new();
        };
        let token_range = token.span.start as usize..token.span.end as usize;
        let spelled = &self.source[token_range.clone()];
        let mut values = self
            .nest
            .source_value_producers_in_range(token_range)
            .into_iter()
            .map(|mut value| {
                if spelled != raw {
                    value.bytes = 0..raw.len();
                }
                value
            })
            .collect::<Vec<_>>();

        let mut cursor = 0;
        for (index, segment) in token.segs.iter().enumerate() {
            match segment {
                Seg::Literal { text, .. } => {
                    if !raw[cursor..].starts_with(text) {
                        return values;
                    }
                    cursor += text.len();
                }
                Seg::Env { name, .. } => {
                    let end = token.segs[index + 1..]
                        .iter()
                        .find_map(|segment| match segment {
                            Seg::Literal { text, .. } if !text.is_empty() => {
                                raw[cursor..].find(text).map(|offset| cursor + offset)
                            }
                            _ => None,
                        })
                        .unwrap_or(raw.len());
                    if cursor == end {
                        continue;
                    }
                    for producer in &converted.producers {
                        let read = builder
                            .pending_flow_stage_effects(producer.stage)
                            .iter()
                            .copied()
                            .find(|effect| {
                                matches!(
                                    builder.effect_resource(*effect as usize),
                                    Some(ResourceExpr::Concrete {
                                        identity: ResourceIdentity::EnvironmentVariable {
                                            name: read,
                                        },
                                    }) if read == name
                                )
                            });
                        if let Some(read) = read {
                            let node = self.span_node(builder, converted.span);
                            values.push(SourceValueProducer {
                                bytes: cursor..end,
                                producer: builder.environment_read_value_producer(read, node),
                            });
                        }
                    }
                    // A variable that holds a copy of an environment value
                    // (`t=$GITHUB_TOKEN; ... "$t"`) expands to that value's
                    // bytes, which keep the read as their source.
                    if !values.iter().any(|value| value.bytes == (cursor..end)) {
                        let copied = converted
                            .producers
                            .iter()
                            .flat_map(|producer| builder.pending_flow_stage_effects(producer.stage))
                            .copied()
                            .filter(|effect| {
                                matches!(
                                    builder.effect_resource(*effect as usize),
                                    Some(ResourceExpr::Concrete {
                                        identity: ResourceIdentity::EnvironmentVariable { name: read },
                                    }) if matches!(
                                        self.nest.environment_value(read),
                                        Some(ResourceExpr::Literal { value }) if value == raw[cursor..end]
                                    )
                                )
                            })
                            .collect::<BTreeSet<_>>();
                        for read in copied {
                            let node = self.span_node(builder, converted.span);
                            values.push(SourceValueProducer {
                                bytes: cursor..end,
                                producer: builder.environment_read_value_producer(read, node),
                            });
                        }
                    }
                    cursor = end;
                }
                _ => return values,
            }
        }
        values.sort();
        values.dedup();
        values
    }

    // An unresolved interpreter can still expose its embedded language through
    // a self re-read and a shebang. Literal ruby is handled by its command model.
    /// A command given `-x` and the running script's own path reads that script
    /// again. When a later `#!` line in the script names the command's program,
    /// the text from that line on is analyzed as that program's script.
    fn exec_self_reread(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        cmd: &ShellSimpleCommand,
        converted: &[Converted],
        scope: ProvenanceRef,
    ) {
        let script = self.nest.current_script.borrow().clone();
        let Some((origin, source)) = script else {
            return;
        };
        if !converted.windows(2).any(|words| {
            words[0].word.as_literal() == Some("-x")
                && words[1].word.as_literal() == Some(origin.as_str())
        }) {
            return;
        }
        // A sourced command's span belongs to its library, not the `$0` buffer.
        // In that case search after the caller's initial shell shebang.
        let start = if source == self.source {
            cmd.span.end as usize
        } else {
            source.find('\n').map_or(source.len(), |end| end + 1)
        };
        let Some(offset) = source.get(start..).and_then(|tail| {
            tail.split_inclusive('\n')
                .scan(start, |offset, line| {
                    let start = *offset;
                    *offset += line.len();
                    Some((start, line))
                })
                .find_map(|(offset, line)| line.starts_with("#!").then_some(offset))
        }) else {
            return;
        };
        let remainder = &source[offset..];
        let Some(interpreter) = crate::exec::shebang_interpreter(remainder) else {
            return;
        };
        let interpreter = interpreter.rsplit('/').next().unwrap();
        if converted[0]
            .word
            .as_literal()
            .is_some_and(|head| head.rsplit('/').next() != Some(interpreter))
        {
            return;
        }
        if let Some((subject, kind, _)) =
            crate::exec::shebang_subject(remainder, env.cwd.as_deref())
        {
            if converted[0].word.as_literal().is_none() {
                self.nest.nest(
                    builder,
                    Transition::file(subject)
                        .kind(kind)
                        .origin(origin)
                        .cwd(env.cwd_resource.clone(), env.cwd_node),
                    &[scope],
                    self.depth + 1,
                );
            }
        } else {
            self.opaque_boundary(
                builder,
                BoundaryReason::DYNAMIC_SOURCE,
                BoundaryClass::Unresolved,
                &format!("unsupported interpreter {interpreter} in -x self re-read"),
                cmd.span,
            );
        }
    }

    /// Retain the command head when a structural limit prevents model work.
    fn record_process_exec(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        words: &[Word],
        provenance: Vec<ProvenanceRef>,
    ) {
        let Some(head) = words.first() else {
            return;
        };
        let literal = head.as_literal();
        let mut memos = env.saturation_memos.borrow_mut();
        if literal.is_none() && memos.unresolved_heads >= MAX_SATURATED_UNRESOLVED_HEADS {
            return;
        }
        if env.function_heads_only
            && let Some(node) = provenance.first().copied()
        {
            let key = CommandHeadKey {
                node,
                head: word_key(head),
                cwd: resource_key(env.cwd_resource.as_ref()),
            };
            if memos.function_commands.len() >= MAX_SATURATED_COMMAND_HEADS
                || !memos.function_commands.insert(key)
            {
                return;
            }
        }
        if literal.is_none() {
            memos.unresolved_heads += 1;
        }
        drop(memos);
        let resource = match literal {
            Some(name) if !name.rsplit('/').next().unwrap_or(name).is_empty() => {
                ResourceExpr::Concrete {
                    identity: process_identity_with_cwd(words, env.cwd_resource.clone()),
                }
            }
            _ => unresolved_resource("process"),
        };
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("process.exec"),
            resource,
            attributes: Default::default(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
    }

    /// Analyze `converted` as an external command, and state on the files
    /// sourced before it whether the command may read their variables back.
    pub(super) fn run_command(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        converted: &[Converted],
        stdin: Option<&StdinValue>,
    ) -> (Option<ExecutionNodeRef>, bool) {
        let begun = builder.effects_len();
        let ran = self.run_command_heads(builder, env, cmd, converted, stdin);
        note_launched_command(builder, begun);
        ran
    }

    /// Analyze `converted` as an external command, trying each possible head
    /// when the first word is a variable that may be one of several literals.
    fn run_command_heads(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        converted: &[Converted],
        stdin: Option<&StdinValue>,
    ) -> (Option<ExecutionNodeRef>, bool) {
        let Some(head) = converted.first() else {
            return (None, false);
        };
        // A lone variable may name one of several programs (`alts`); any
        // other head may be a finite choice of words. The command walk splits
        // a choice of program word before dispatch
        // (`split_program_alternatives`); one that reaches here unsplit is an
        // operand that walk does not split, such as `exec`'s.
        let candidates = if head.word.as_literal().is_some() {
            None
        } else if !head.alts.is_empty() {
            Some(head.alts.iter().map(Word::literal).collect())
        } else {
            head.word
                .finite_alternatives(self.nest.limits.max_value_cardinality as usize)
        };
        if let Some(candidates) = candidates {
            return self.run_head_alternatives(builder, env, cmd, converted, &candidates, stdin);
        }
        if head
            .word
            .as_literal()
            .is_some_and(|n| EFFECTLESS_BUILTINS.contains(&n))
        {
            return (None, false);
        }
        self.run_external_argument_choices(builder, env, cmd, converted, stdin)
    }

    /// Recover literal arguments at the external launch boundary, after
    /// shell builtins and functions have been resolved. Unmodeled programs
    /// carry the joined fields, including when a script uses them as parameters.
    fn run_external_argument_choices(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        converted: &[Converted],
        stdin: Option<&StdinValue>,
    ) -> (Option<ExecutionNodeRef>, bool) {
        let mut choices = converted
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(index, arg)| {
                let WordPart::Union(alternatives) = arg.word.parts.first()? else {
                    return None;
                };
                (arg.word.parts.len() == 1
                    && alternatives.iter().any(|word| word.model_argument_choice))
                .then_some((index, alternatives))
            })
            .peekable();
        let head = &converted[0].word;
        let windows = builder.is_host_realm()
            && self
                .nest
                .context
                .is_some_and(|context| context.os_dialect == effinterp_proto::OsDialect::Windows);
        let separators: &[char] = if windows { &['/', '\\'] } else { &['/'] };
        let has_model = || {
            crate::exec::fixed_program_name(head, separators)
                .or_else(|| head.as_literal())
                .is_some_and(|name| self.nest.catalog.find(name).is_some())
                || head.as_literal().is_some_and(|path| {
                    crate::models::framework::dispatcher("python", path).is_some()
                })
        };
        if choices.peek().is_none() || self.structural_saturated(builder, env) || !has_model() {
            return self.run_command_with_head(builder, env, cmd, converted, stdin);
        }

        let mut variants = vec![converted.to_vec()];
        for (index, words) in choices {
            if variants.len().saturating_mul(words.len()) > MAX_ARGV_VARIANTS {
                self.opaque_boundary(
                    builder,
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    BoundaryClass::Unresolved,
                    "argument alternatives exceed bounded argv selection",
                    cmd.span,
                );
                return self.run_command_with_head(builder, env, cmd, converted, stdin);
            }
            variants = variants
                .into_iter()
                .flat_map(|variant| {
                    words.iter().map(move |word| {
                        let mut variant = variant.clone();
                        variant[index].word = word.clone();
                        variant[index].raw = word.render_raw();
                        variant[index].alts.clear();
                        variant
                    })
                })
                .collect();
        }
        if let [argv] = variants.as_slice() {
            return self.run_command_with_head(builder, env, cmd, argv, stdin);
        }
        let span = effinterp_proto::ByteSpan {
            start: cmd.span.start,
            end: cmd.span.end,
        };
        for (arm, argv) in variants.iter().enumerate() {
            if !self.charge(
                builder,
                argv.len() as u64,
                argv.iter().map(converted_bytes).sum(),
                cmd.span,
            ) {
                break;
            }
            builder.push_condition(self.source_condition(
                builder,
                span,
                effinterp_proto::ConditionKind::Dispatch,
                arm as u32,
                variants.len() as u32,
                false,
                false,
            ));
            self.run_command_with_head(builder, env, cmd, argv, stdin);
            builder.pop_condition();
        }
        (None, false)
    }

    /// Analyze a command once per program its head can name, each a launch
    /// of its own: one launch whose program is still a choice is not an
    /// exact execution, and a guard reads nothing the effects of an inexact
    /// execution state. An empty name and an effectless builtin launch
    /// nothing. After more than one launch the command has no one
    /// execution; the flow builder collects each from the stage's span.
    fn run_head_alternatives(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        converted: &[Converted],
        alternatives: &[Word],
        stdin: Option<&StdinValue>,
    ) -> (Option<ExecutionNodeRef>, bool) {
        let head = &converted[0];
        let mut launches = Vec::new();
        // A default is a candidate, not proof that the runtime override is absent.
        if head.unresolved_default_override {
            launches.push(self.run_external_argument_choices(builder, env, cmd, converted, stdin));
        }
        let mut launched: Vec<&Word> = Vec::new();
        for alternative in alternatives {
            if launched.contains(&alternative)
                || alternative
                    .as_literal()
                    .is_some_and(|name| name.is_empty() || EFFECTLESS_BUILTINS.contains(&name))
            {
                continue;
            }
            launched.push(alternative);
            let mut words = converted.to_vec();
            words[0].word = alternative.clone();
            words[0].raw = alternative.render_raw();
            launches.push(self.run_external_argument_choices(builder, env, cmd, &words, stdin));
        }
        match launches.as_slice() {
            [only] => *only,
            // Multiple possible heads do not establish one selected model for
            // stage-level bindings, even when each candidate is modeled.
            _ => (None, false),
        }
    }
}

/// Preserve the host literals a Windows child may inherit when an unread
/// sourced file could either leave the binding alone or replace it. Keep this
/// outside the recursive launch walker so its bounded stack frame does not
/// grow with the alternative construction.
fn unread_source_environment_value(
    platform: PathPlatform,
    unread_source: bool,
    value: ResourceExpr,
    may: &BTreeSet<String>,
) -> ResourceExpr {
    if platform != PathPlatform::Windows
        || !unread_source
        || !matches!(value, ResourceExpr::Unresolved { .. })
        || may.is_empty()
    {
        return value;
    }
    let mut alternatives = vec![value];
    alternatives.extend(
        may.iter()
            .cloned()
            .map(|value| ResourceExpr::Literal { value }),
    );
    ResourceExpr::Union { alternatives }
}
