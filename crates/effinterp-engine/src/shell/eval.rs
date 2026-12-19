//! Shell evaluation of one simple command. This file owns `dispatch_argv`:
//! builtin, alias and function dispatch for a resolved argv. Each child module
//! owns one further question about a command: `simple_command` (expansion and
//! head resolution up to the argv), `word_expansion`, `command_substitution`,
//! `variable_binding`, `redirection`, `directory_change`, `arithmetic`,
//! `source_and_eval`, `literal_output`, `function_call`,
//! `path_binding_dispatch`, `conditional_shell_state`, `process_execution`,
//! `producer_wiring`, `obfuscated_command`, `deferred_process`, and
//! `nested_shell_source`.

use std::collections::BTreeSet;
use std::rc::Rc;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, CoverageLevel, Domain, Effect, ExecutionNodeRef,
    Modality, Operation, ProvenanceKind, ResourceExpr, ResourceIdentity,
};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::control_flow::SiteFacts;
use crate::flow::Descriptor;
use crate::models::StdinValue;
use crate::paths::join_cwd;
use crate::word::{Word, WordPart};

use super::captured_file::stdin_after_assignments;
use super::lex::{RedirKind, Seg, ShellDupTarget, ShellSpan, WordTok};
use super::name_tables::{AliasDefinition, FunctionBinding, PathBindings};
use super::parse::ShellSimpleCommand;
use super::positional_arguments::PositionalArguments;
use super::referenced_inputs::referenced_inputs_with_substitutions;
use super::saturation_memos::{function_head_group_key, function_head_key};
use super::shell_env::{ArrayValue, ReadonlyState, ShellEnv};
use super::{
    Converted, EFFECTLESS_BUILTINS, MAX_ARGV_VARIANTS, MAX_SATURATED_FUNCTION_STEPS,
    MAX_WALK_DEPTH, RUNTIME_HOME_SELECTORS, Shell, Termination, parse, shell_builtin,
};

pub(super) mod arithmetic;
mod builtin_options;
mod captured_assignments;
pub(super) mod command_substitution;
pub(in crate::shell) mod conditional_shell_state;
mod deferred_process;
mod directory_change;
mod function_call;
mod function_output;
mod literal_output;
mod nested_shell_source;
mod obfuscated_command;
mod path_binding_dispatch;
pub(in crate::shell) mod printed_pattern;
mod process_execution;
pub(super) mod producer_wiring;
pub(super) mod redirection;
mod simple_command;
pub(super) mod source_and_eval;
pub(in crate::shell) mod source_search;
mod startup_prompt;
pub(super) mod variable_binding;
pub(super) mod word_expansion;
mod zsh_tcp;

use conditional_shell_state::ConditionalShellState;
use directory_change::{
    DirectoryChange, directory_change, directory_target, host_runtime_cwd, may_be_zsh,
    physical_depth_after, pwd_follows_cwd,
};
use function_call::function_call_facts;
use nested_shell_source::NestedShellMode;
use variable_binding::variable_declaration::{
    TopLevelLocal, declaration_options, declaration_targets, top_level_local,
};
use variable_binding::{bind_scalar_variable, unset_scalar_variable};
pub(super) use word_expansion::parameter_expansion::shell_sets_initial_value;
use word_expansion::variable_expansion::variable_provenance_node;

/// bash's fallback for a command name it cannot resolve.
const COMMAND_NOT_FOUND_HANDLE: &str = "command_not_found_handle";

fn word_holds_pid(word: &Word) -> bool {
    word.as_literal().and_then(crate::positive_pid).is_some()
        || word.parts.iter().any(|part| match part {
            WordPart::Value(value) => {
                value.background_launch().is_some() || value.captured_file_path().is_some()
            }
            WordPart::Union(words) => words.iter().any(word_holds_pid),
            _ => false,
        })
}

/// `unset -f NAME` removes the function NAME on every path where
/// `readonly -f` did not fix it. A conditional unset keeps each such path
/// with and without the function.
fn unset_function(env: &mut ShellEnv, name: &str, conditional: bool) {
    let mut bindings = match env.function_alternatives.remove(name) {
        Some(bindings) => bindings,
        None if env.readonly_functions.contains(name) => return,
        None => match env.functions.get(name) {
            Some(function) => vec![((Some(Rc::clone(function)), false), None)],
            None => return,
        },
    };
    let removed: PathBindings<FunctionBinding> = bindings
        .iter()
        .filter(|((function, readonly), _)| function.is_some() && !*readonly)
        .map(|(_, condition)| ((None, false), condition.clone()))
        .collect();
    if !conditional {
        bindings.retain(|((function, readonly), _)| function.is_none() || *readonly);
    }
    bindings.extend(removed);
    if bindings
        .iter()
        .all(|((function, readonly), _)| function.is_none() && !*readonly)
    {
        env.functions.remove(name);
    } else if let [((function, readonly), _)] = &bindings[..] {
        match function {
            Some(function) => env.functions.insert(name.to_string(), Rc::clone(function)),
            None => env.functions.remove(name),
        };
        if *readonly {
            env.readonly_functions.insert(name.to_string());
        } else {
            env.readonly_functions.remove(name);
        }
    } else {
        env.function_alternatives.insert(name.to_string(), bindings);
    }
}

/// Whether a builtin may leave a runtime home selector
/// (`RUNTIME_HOME_SELECTORS`) holding a value this walk does not model.
/// Only an assignment, `export` and `unset` of a literal name are modeled
/// exactly. `eval` and any nameref may reach a selector indirectly; the
/// other builtins that bind a variable count when one of the names they are
/// given is a selector or not a literal.
///
/// Scope: the rule follows a selector through assignments, `export`, `unset`,
/// `read`, `readonly`, `declare`/`local`, namerefs and `printf -v` (and `eval`
/// as a whole). A selector set any other way, such as `getopts`, `let`,
/// `$(( X=... ))` or a file sourced from a path chosen at run time, is an
/// accepted limit.
/// The variable a declaration operand names: `NAME` from `NAME=VALUE`,
/// `NAME+=VALUE`, `NAME[SUB]=VALUE` or a bare `NAME`, as the builtin binds
/// it. `None` for an operand that is not a literal name or assignment.
fn declaration_operand_name(word: &Word) -> Option<&str> {
    let operand = word
        .split_assignment()
        .map(|(name, _)| name)
        .or_else(|| word.as_literal())?;
    let name = operand.strip_suffix('+').unwrap_or(operand);
    let name = name.split_once('[').map_or(name, |(name, _)| name);
    (!name.is_empty()).then_some(name)
}

fn may_change_runtime_home(name: &str, operands: &[Converted]) -> bool {
    // A name that is not a literal may be a selector.
    fn selects<'a>(mut names: impl Iterator<Item = Option<&'a str>>) -> bool {
        names.any(|name| name.is_none_or(|name| RUNTIME_HOME_SELECTORS.contains(&name)))
    }
    let names = || {
        operands
            .iter()
            .map(|operand| match operand.word.split_assignment() {
                Some((name, _)) => Some(name),
                None => operand.word.as_literal(),
            })
    };
    let option = |letter: char| {
        operands
            .iter()
            .map_while(|operand| operand.word.as_literal())
            .take_while(|text| text.starts_with('-') && *text != "--")
            .any(|text| text.contains(letter))
    };
    match name {
        "eval" => true,
        "declare" | "typeset" | "local" => option('n') || selects(names()),
        "readonly" | "read" | "mapfile" | "readarray" => selects(names()),
        "export" => option('n') && selects(names()) || names().any(|name| name.is_none()),
        // `printf -v NAME` or `printf -vNAME`; an option that is not a literal
        // may be either, unless nothing follows it to assign.
        "printf" => match operands
            .first()
            .and_then(|operand| operand.word.as_literal())
        {
            Some("-v") => selects(
                operands
                    .get(1)
                    .map(|operand| operand.word.as_literal())
                    .into_iter(),
            ),
            Some(option) => option
                .strip_prefix("-v")
                .is_some_and(|name| RUNTIME_HOME_SELECTORS.contains(&name)),
            None => operands.len() > 1,
        },
        _ => false,
    }
}

fn literal_output(
    name: Option<&str>,
    converted: &[Converted],
    stdin: Option<&StdinValue>,
    max_bytes: u64,
) -> Option<String> {
    let args = converted
        .get(1..)?
        .iter()
        .map(|word| word.word.as_literal())
        .collect::<Option<Vec<_>>>()?;
    literal_output::render(
        name,
        &args,
        stdin.and_then(|stdin| stdin.word.as_literal()),
        max_bytes,
    )
}

impl Shell<'_> {
    #[allow(clippy::too_many_arguments)]
    fn dispatch_argv(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        converted: &[Converted],
        name: Option<&str>,
        first_retained_token: Option<usize>,
        stdin: Option<&StdinValue>,
        persist: bool,
        conditional: bool,
        guarded: bool,
    ) -> (
        Option<ExecutionNodeRef>,
        Option<Termination>,
        SiteFacts,
        bool,
    ) {
        if let Some(name) = name
            && let Some(dispatched) = self.dispatch_path_bindings(
                builder,
                env,
                cmd,
                converted,
                name,
                first_retained_token,
                stdin,
                persist,
                guarded,
            )
        {
            return dispatched;
        }
        // The shell expands an alias while it reads the line, so an aliased
        // head word runs its alias text rather than a function, `builtin`
        // or `command` of that name.
        let aliased = name.is_some_and(|name| {
            !quoted_head(&cmd.words[0]) && self.alias_expansion(env, name, cmd.span).is_some()
        });
        if !aliased
            && env.expand_aliases
            && !quoted_head(&cmd.words[0])
            && name.is_some_and(|name| env.unread_alias_names || env.unread_aliases.contains(name))
        {
            self.opaque_boundary(
                builder,
                BoundaryReason::UNRESOLVED_COMMAND,
                BoundaryClass::Unresolved,
                "alias definition is not statically recoverable",
                cmd.span,
            );
        }
        // `builtin NAME` and `command NAME` skip function lookup. A shell
        // builtin operand runs in this shell, so its state changes persist.
        if !aliased
            && let Some(prefix @ ("builtin" | "command")) = name
            && !env.functions.contains_key(prefix)
            && let Some(rest) = if prefix == "builtin" {
                let start = 1 + usize::from(
                    converted.get(1).and_then(|word| word.word.as_literal()) == Some("--"),
                );
                converted.get(start..).filter(|rest| !rest.is_empty())
            } else {
                command_wrapper_operand(converted)
            }
            && let Some(builtin) = rest[0].word.as_literal()
            && super::shell_builtin(builtin)
            && !env.disabled_builtins.contains(builtin)
        {
            let offset = converted.len() - rest.len();
            let shadow = env.functions.remove(builtin);
            let dispatched = self.dispatch_argv(
                builder,
                env,
                cmd,
                rest,
                Some(builtin),
                first_retained_token.map(|index| index + offset),
                stdin,
                persist,
                conditional,
                guarded,
            );
            if let Some(entry) = shadow {
                env.functions.entry(builtin.to_string()).or_insert(entry);
            }
            return dispatched;
        }
        // A function defined earlier in this script shadows builtins and
        // externals: walk its body at the call site. Unknown names fall
        // through to the builtin/external match below.
        let mut functions = Vec::new();
        let mut pattern_dispatch = false;
        if let Some(fname) = name.or_else(|| {
            self.nest
                .resolver
                .and_then(|_| converted[0].word.as_literal())
        }) {
            if !aliased && let Some(entry) = env.functions.get(fname) {
                functions.push((fname.to_string(), entry.clone()));
            }
        } else if self.nest.resolver.is_some()
            && let Some(pattern) = crate::SourcePattern::from_command_word(&converted[0].word)
        {
            pattern_dispatch = true;
            functions.extend(
                env.functions
                    .iter()
                    .filter(|(name, entry)| entry.source_origin.is_some() && pattern.matches(name))
                    .map(|(name, entry)| (name.clone(), entry.clone())),
            );
            functions.sort_by(|a, b| a.0.cmp(&b.0));
        }
        // bash runs `command_not_found_handle` when a name resolves to no
        // function, builtin, or file. Whether it resolves is not known here,
        // so the handler becomes one dispatch arm beside the command itself.
        // A name with a slash is a pathname, never searched, and a missing
        // one fails without the handler. Neither is a `hash -p` binding or an
        // alias that expands here, unless an earlier branch or a guard left it
        // unsettled.
        let mut handler_dispatch = false;
        if functions.is_empty()
            && let Some(fname) = name
            && !fname.contains('/')
            && !super::shell_builtin(fname)
            && self.nest.catalog.find(fname).is_none()
            && (!env.hashed.contains_key(fname)
                || env.hash_alternatives.contains_key(fname)
                || env.uncertain_bindings.contains(fname))
            && (self.alias_expansion(env, fname, cmd.span).is_none()
                || env.alias_alternatives.contains_key(fname)
                || env.uncertain_bindings.contains(fname))
            && let Some(entry) = env.functions.get(COMMAND_NOT_FOUND_HANDLE).cloned()
        {
            pattern_dispatch = true;
            handler_dispatch = true;
            functions.push((COMMAND_NOT_FOUND_HANDLE.to_string(), entry));
        }
        if !functions.is_empty() {
            let merge_state = persist
                && (pattern_dispatch
                    || functions.iter().any(|(_, entry)| {
                        entry.source_condition.is_some() || !entry.alternatives.is_empty()
                    }));
            let mut state = merge_state.then(|| ConditionalShellState::new(env));
            let mut facts: Option<SiteFacts> = None;
            let mut termination = None;
            let mut all_terminate = true;
            let dispatch_arms = functions.len() as u32 + 1;
            for (ordinal, (fname, entry)) in functions.into_iter().enumerate() {
                if pattern_dispatch {
                    // An unresolved head may select another function or no known name.
                    builder.push_condition(self.source_condition(
                        builder,
                        effinterp_proto::ByteSpan {
                            start: cmd.span.start,
                            end: cmd.span.end,
                        },
                        effinterp_proto::ConditionKind::Dispatch,
                        ordinal as u32,
                        dispatch_arms,
                        false,
                        false,
                    ));
                }
                let mut entries = entry.alternatives.clone();
                entries.push(entry);
                for entry in entries {
                    if let Some(state) = &state {
                        state.reset(env);
                    }
                    let prior_heads_only = env.function_heads_only;
                    let heads_only = prior_heads_only
                        || self.nest.budget.exhausted()
                        || builder.execution_saturated();
                    // Keep distinct argv-forwarded command heads while bounding repeated
                    // input shapes for the same function and first positional argument.
                    let group =
                        heads_only.then(|| function_head_group_key(&entry, &converted[1..]));
                    if heads_only {
                        let mut memos = env.saturation_memos.borrow_mut();
                        if memos.function_steps >= MAX_SATURATED_FUNCTION_STEPS
                            || memos
                                .function_groups
                                .get(group.as_ref().unwrap())
                                .copied()
                                .unwrap_or_default()
                                >= MAX_ARGV_VARIANTS
                        {
                            facts
                                .get_or_insert_with(SiteFacts::unknown)
                                .merge(&SiteFacts::unknown());
                            all_terminate = false;
                            continue;
                        }
                        // Key construction expands reachable variables, so it is
                        // part of the same bounded recovery work as the body walk.
                        memos.function_steps += 1;
                    }
                    let key = if heads_only {
                        let refs = entry.saturated_inputs.get_or_init(|| {
                            referenced_inputs_with_substitutions(
                                &entry.body,
                                self.nest
                                    .limits
                                    .max_execution_depth
                                    .min(MAX_WALK_DEPTH as u64)
                                    as u32,
                            )
                        });
                        let Some(key) = function_head_key(
                            &entry,
                            refs,
                            &converted[1..],
                            env,
                            self.nest
                                .limits
                                .max_shell_function_depth
                                .saturating_sub(env.active.len() as u64 + 1),
                        ) else {
                            facts
                                .get_or_insert_with(SiteFacts::unknown)
                                .merge(&SiteFacts::unknown());
                            all_terminate = false;
                            continue;
                        };
                        Some(key)
                    } else {
                        None
                    };
                    if key
                        .as_ref()
                        .is_some_and(|key| env.saturation_memos.borrow().functions.contains(key))
                    {
                        facts
                            .get_or_insert_with(SiteFacts::unknown)
                            .merge(&SiteFacts::unknown());
                        all_terminate = false;
                        continue;
                    }
                    let refusals = self.nest.budget.function_depth_refusals();
                    env.function_heads_only = heads_only;
                    if let Some(condition) = &entry.source_condition {
                        if persist {
                            env.restrict_directory(condition, self.nest.limits);
                        }
                        builder.push_bound_condition(condition.clone());
                    }
                    let recursive = env.active.iter().any(|active| active.0 == fname);
                    // The handler receives the whole command line as its
                    // arguments; a function call drops its own name.
                    let (walked, entry_termination) = self.call_function(
                        builder,
                        env,
                        &fname,
                        &entry,
                        &converted[usize::from(!handler_dispatch)..],
                        cmd,
                        persist,
                        conditional || pattern_dispatch || entry.source_condition.is_some(),
                        guarded,
                    );
                    let entry_facts = match &walked {
                        Some(requirements) => function_call_facts(requirements),
                        None if recursive => SiteFacts::widened(),
                        None => SiteFacts::unknown(),
                    };
                    if let Some(facts) = &mut facts {
                        facts.merge(&entry_facts);
                    } else {
                        facts = Some(entry_facts);
                    }
                    if let Some(state) = &mut state {
                        state.observe(env, self.nest.limits);
                    }
                    all_terminate &= entry_termination.is_some();
                    termination = entry_termination;
                    if entry.source_condition.is_some() {
                        builder.pop_condition();
                    }
                    env.function_heads_only = prior_heads_only;
                    if walked.is_some()
                        && refusals == self.nest.budget.function_depth_refusals()
                        && let Some(key) = key
                    {
                        let mut memos = env.saturation_memos.borrow_mut();
                        if memos.functions.insert(key) {
                            *memos.function_groups.entry(group.unwrap()).or_default() += 1;
                        }
                    }
                }
                if pattern_dispatch {
                    builder.pop_condition();
                }
            }
            if let Some(mut state) = state {
                if pattern_dispatch {
                    state.include_skipped_directory(self.nest.limits);
                }
                state.merge(env, false, None);
            }
            if pattern_dispatch {
                // Matching functions do not exhaust an unresolved command head.
                builder.push_condition(self.source_condition(
                    builder,
                    effinterp_proto::ByteSpan {
                        start: cmd.span.start,
                        end: cmd.span.end,
                    },
                    effinterp_proto::ConditionKind::Dispatch,
                    dispatch_arms - 1,
                    dispatch_arms,
                    false,
                    false,
                ));
                let (execution, model_eligible) =
                    self.run_command(builder, env, cmd, converted, stdin);
                builder.pop_condition();
                return (execution, None, SiteFacts::unknown(), model_eligible);
            }
            return (
                None,
                termination.filter(|_| all_terminate),
                facts.unwrap_or_else(SiteFacts::unknown),
                false,
            );
        }

        let captured = (name == Some("export"))
            .then(|| self.captured_assignments(builder, env, cmd, converted))
            .flatten();
        let converted = captured.as_deref().unwrap_or(converted);
        let mut declaration_exports = None;
        // `readonly` with no name lists the readonly variables.
        let lists_readonly = name == Some("readonly")
            && converted[1..].iter().all(|option| {
                option.word.as_literal().is_some_and(|option| {
                    option == "--"
                        || option.len() > 1
                            && option.starts_with('-')
                            && option[1..].chars().all(|flag| "paA".contains(flag))
                })
            });
        let listing_handled = if matches!(name, Some("export" | "declare" | "typeset" | "set"))
            || lists_readonly
        {
            let command = name.unwrap();
            let mut operands = 1;
            let mut print = false;
            let mut export = false;
            let mut functions = false;
            let mut mutation = false;
            // The listing is filtered by an attribute other than export:
            // the option letters of the attributes it asks for.
            let mut filter = BTreeSet::new();
            if lists_readonly {
                filter.insert('r');
            }
            // `readonly -a` and `-A` keep its listing to the readonly arrays
            // of that kind.
            let mut readonly_kinds = BTreeSet::new();
            let mut unknown = false;
            if command != "set" {
                while let Some(word) = converted.get(operands) {
                    match word.word.as_literal() {
                        Some("--") => {
                            operands += 1;
                            break;
                        }
                        Some(flag) if flag.starts_with('-') && flag.len() > 1 => {
                            for flag in flag[1..].chars() {
                                match flag {
                                    'p' => print = true,
                                    'x' if command != "export" => export = true,
                                    'f' => functions = true,
                                    'F' if command != "export" => functions = true,
                                    'n' => {
                                        mutation = true;
                                        if command != "export" {
                                            filter.insert(flag);
                                        }
                                    }
                                    'a' | 'A' if command == "readonly" => {
                                        mutation = true;
                                        readonly_kinds.insert(flag);
                                    }
                                    'a' | 'A' | 'g' | 'I' | 'i' | 'l' | 'r' | 't' | 'u'
                                        if command != "export" =>
                                    {
                                        mutation = true;
                                        if flag != 'g' && flag != 'I' {
                                            filter.insert(flag);
                                        }
                                    }
                                    _ => unknown = true,
                                }
                            }
                            operands += 1;
                        }
                        _ => break,
                    }
                }
            }
            let listing = if command == "set" {
                converted.len() == 1
            } else if command == "export" {
                operands == converted.len()
            } else {
                // Without a name, `declare` lists the variables its options
                // select, and every variable when it has none.
                print || operands == converted.len()
            };
            let attributes = !filter.is_empty();
            // Which variables a listing without names prints. An attribute
            // filter selects the variables bearing any attribute it names. A
            // list assignment makes an indexed array of a name no declaration
            // made associative.
            let bears = |env: &ShellEnv, name: &str| {
                let mut borne = env.attributed.get(name).cloned().unwrap_or_default();
                if env.arrays.contains_key(name) && !borne.contains(&'A') {
                    borne.insert('a');
                }
                !borne.is_disjoint(&filter)
                    && (readonly_kinds.is_empty() || !borne.is_disjoint(&readonly_kinds))
            };
            let selects = |env: &ShellEnv, name: &str| {
                command == "set"
                    || if attributes {
                        bears(env, name) || export && env.exported.contains(name)
                    } else {
                        command != "export" && (print || !export) || env.exported.contains(name)
                    }
            };
            if command == "export"
                && !functions
                && !mutation
                && converted[operands..].iter().any(|target| {
                    target.word.as_literal().is_none() && target.word.split_assignment().is_none()
                })
            {
                self.opaque_boundary(
                    builder,
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    BoundaryClass::Unresolved,
                    "environment listing operands may expand to no names",
                    cmd.span,
                );
            }
            if !functions && export && matches!(command, "declare" | "typeset") {
                declaration_exports = Some(operands);
            }
            // An exported name the walk cannot read may be one that selects
            // a repository or configuration for the commands that follow.
            if (command == "export" || export)
                && !functions
                && converted[operands..].iter().any(|target| {
                    target.word.as_literal().is_none() && target.word.split_assignment().is_none()
                })
            {
                builder.note_unknown_environment_name();
            }
            if functions {
                false
            } else if unknown {
                self.opaque_boundary(
                    builder,
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    BoundaryClass::Unresolved,
                    "environment listing options are unresolved",
                    cmd.span,
                );
                false
            } else if listing && (!mutation || operands == converted.len()) {
                let node = self.span_node(builder, cmd.span);
                if operands < converted.len() {
                    for target in &converted[operands..] {
                        let name = target.word.as_literal();
                        if name.is_some_and(|name| {
                            !name
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                                || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                                || !env.arrays.contains_key(name)
                                    && (env.unset.contains(name)
                                        || self.nest.environment_is_closed()
                                            && !env.vars.contains_key(name))
                        }) {
                            continue;
                        }
                        let mut provenance = vec![node];
                        provenance.extend(target.assign_nodes.iter().copied());
                        if let Some(name) = name {
                            if let Some(entry) = env.vars.get_mut(name) {
                                provenance.push(variable_provenance_node(
                                    builder,
                                    self.scope,
                                    entry,
                                    &env.chain_held,
                                ));
                            }
                        } else {
                            self.opaque_boundary(
                                builder,
                                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                                BoundaryClass::Unresolved,
                                "environment listing name is unresolved",
                                target.span,
                            );
                        }
                        crate::models::environment_disclosure(builder, name, provenance);
                    }
                } else if self.nest.environment_is_closed() || attributes && !export {
                    // Every variable an attribute filter selects is one this
                    // walk saw declared, so each is named even where the
                    // environment's own names are unknown.
                    let mut names = if attributes && !export {
                        env.attributed.keys().cloned().collect::<BTreeSet<_>>()
                    } else {
                        env.vars.keys().cloned().collect()
                    };
                    names.extend(env.arrays.keys().cloned());
                    for name in names {
                        // An observed absence stays in `unset` under an array
                        // assignment, which does set the name.
                        if env.unset.contains(&name) && !env.arrays.contains_key(&name)
                            || !selects(env, &name)
                        {
                            continue;
                        }
                        let mut provenance = vec![node];
                        if let Some(entry) = env.vars.get_mut(&name) {
                            provenance.push(variable_provenance_node(
                                builder,
                                self.scope,
                                entry,
                                &env.chain_held,
                            ));
                            provenance.extend(entry.antecedents.iter().copied());
                        }
                        crate::models::environment_disclosure(builder, Some(&name), provenance);
                    }
                } else {
                    let mut provenance = vec![node];
                    for name in env.vars.keys().cloned().collect::<BTreeSet<_>>() {
                        let selected = selects(env, &name);
                        let entry = env.vars.get_mut(&name).unwrap();
                        if !env.unset.contains(&name) && selected {
                            provenance.push(variable_provenance_node(
                                builder,
                                self.scope,
                                entry,
                                &env.chain_held,
                            ));
                        }
                    }
                    crate::models::environment_disclosure(builder, None, provenance);
                    // The listing of every variable names none, so each
                    // array it prints is stated beside it: an array's
                    // elements are found by its name.
                    for name in env.arrays.keys().cloned().collect::<BTreeSet<_>>() {
                        if selects(env, &name) {
                            crate::models::environment_disclosure(builder, Some(&name), vec![node]);
                        }
                    }
                }
                true
            } else {
                false
            }
        } else {
            false
        };

        if name.is_some_and(|name| may_change_runtime_home(name, &converted[1..])) {
            env.runtime_homes_unknown = true;
        }
        let mut terminates = None;
        let mut model_eligible = false;
        let execution = match name {
            _ if listing_handled => None,
            // Alias expansion happens while the shell reads the line, before
            // any function, builtin, or hashed name is considered. A quoted or
            // escaped head word is never an alias.
            Some(aliased)
                if !quoted_head(&cmd.words[0])
                    && self.alias_expansion(env, aliased, cmd.span).is_some() =>
            {
                let (text, mut expanding) = self
                    .alias_chain(env, aliased, cmd.span)
                    .expect("alias expansion");
                let arguments = converted[1..]
                    .iter()
                    .map(|argument| argument.word.as_literal())
                    .collect::<Option<Vec<_>>>();
                match arguments {
                    Some(arguments) => {
                        // An alias ending in a blank makes the next word an
                        // alias candidate too (`alias run='command '`).
                        let mut words = vec![text];
                        let mut expands_next = words[0].ends_with([' ', '\t']);
                        for argument in arguments {
                            let expansion = expands_next
                                .then(|| self.alias_chain(env, argument, cmd.span))
                                .flatten();
                            expands_next = expansion
                                .as_ref()
                                .is_some_and(|(text, _)| text.ends_with([' ', '\t']));
                            words.push(match expansion {
                                Some((text, names)) => {
                                    expanding.extend(names);
                                    text
                                }
                                None => argument.to_string(),
                            });
                        }
                        let source = words.join(" ");
                        let call_site = self.span_node(builder, cmd.span);
                        let from_subject = builder.source_from_subject(Some(call_site))
                            && expanding.iter().all(|name| env.aliases[name].from_subject);
                        // The shell does not expand an alias again inside
                        // the text it is expanding (`alias rm='rm -f'`).
                        let hidden = expanding
                            .iter()
                            .filter_map(|name| env.aliases.remove_entry(name))
                            .collect::<Vec<_>>();
                        let execution = self.nested_shell_source(
                            builder,
                            env,
                            &source,
                            cmd.span,
                            NestedShellMode::Persist,
                            Some(from_subject.into()),
                        );
                        for (name, definition) in hidden {
                            env.aliases.entry(name).or_insert(definition);
                        }
                        execution
                    }
                    None => {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                            BoundaryClass::Unresolved,
                            "alias arguments are not statically recoverable",
                            cmd.span,
                        );
                        None
                    }
                }
            }
            // `hash -p PATH NAME` makes NAME run PATH, unless a builtin of
            // that name is still enabled and runs first.
            Some(hashed)
                if env.hashed.contains_key(hashed)
                    && (!shell_builtin(hashed) || env.disabled_builtins.contains(hashed)) =>
            {
                let mut argv = converted.to_vec();
                argv[0].word = Word::literal(&env.hashed[hashed]);
                let (execution, eligible) = self.run_command(builder, env, cmd, &argv, stdin);
                model_eligible |= eligible;
                execution
            }
            Some("alias") => {
                if persist {
                    for target in &converted[1..] {
                        // A later command of this name runs text Nah could
                        // not read, once expansion is on.
                        let Some(operand) = target.word.as_literal() else {
                            match target.word.literal_prefix().split_once('=') {
                                Some((name, _)) => {
                                    env.aliases.remove(name);
                                    env.alias_alternatives.remove(name);
                                    env.unread_aliases.insert(name.to_string());
                                }
                                None => env.unread_alias_names = true,
                            }
                            continue;
                        };
                        let Some((name, text)) = operand.split_once('=') else {
                            continue;
                        };
                        env.unread_aliases.remove(name);
                        let definition_site = self.span_node(builder, target.span);
                        env.aliases.insert(
                            name.to_string(),
                            AliasDefinition {
                                text: text.to_string(),
                                end: target.span.end,
                                from_subject: builder.source_from_subject(Some(definition_site))
                                    && cmd.words.iter().any(|word| {
                                        word.span == target.span
                                            && command_substitution::spelled_text(word).is_some()
                                    }),
                            },
                        );
                        env.alias_alternatives.remove(name);
                        if conditional || guarded {
                            env.uncertain_bindings.insert(name.to_string());
                        } else {
                            env.uncertain_bindings.remove(name);
                        }
                    }
                }
                None
            }
            Some("unalias") => {
                if persist {
                    for target in &converted[1..] {
                        match target.word.as_literal() {
                            Some("-a") => {
                                env.aliases.clear();
                                env.alias_alternatives.clear();
                                env.unread_aliases.clear();
                                env.unread_alias_names = false;
                            }
                            Some(name) => {
                                env.aliases.remove(name);
                                env.alias_alternatives.remove(name);
                                env.unread_aliases.remove(name);
                            }
                            None => {}
                        }
                    }
                }
                None
            }
            Some("hash") => {
                if persist {
                    let mut index = 1;
                    while let Some(target) = converted.get(index) {
                        match target.word.as_literal() {
                            Some("-r") => {
                                env.hashed.clear();
                                env.hash_alternatives.clear();
                            }
                            Some("-d") => {
                                if let Some(name) =
                                    converted.get(index + 1).and_then(|w| w.word.as_literal())
                                {
                                    env.hashed.remove(name);
                                    env.hash_alternatives.remove(name);
                                }
                                index += 1;
                            }
                            Some("-p") => {
                                let path =
                                    converted.get(index + 1).and_then(|w| w.word.as_literal());
                                let name =
                                    converted.get(index + 2).and_then(|w| w.word.as_literal());
                                if let (Some(path), Some(name)) = (path, name) {
                                    env.hashed.insert(name.to_string(), path.to_string());
                                    env.hash_alternatives.remove(name);
                                    if conditional || guarded {
                                        env.uncertain_bindings.insert(name.to_string());
                                    } else {
                                        env.uncertain_bindings.remove(name);
                                    }
                                }
                                index += 2;
                            }
                            _ => {}
                        }
                        index += 1;
                    }
                }
                None
            }
            // `enable -n NAME` turns a builtin off for the rest of the shell.
            Some("enable") => {
                if persist {
                    let disable = converted[1..]
                        .iter()
                        .any(|word| word.word.as_literal() == Some("-n"));
                    for target in &converted[1..] {
                        let Some(name) = target.word.as_literal() else {
                            continue;
                        };
                        if name.starts_with('-') {
                            continue;
                        }
                        if disable {
                            env.disabled_builtins.insert(name.to_string());
                        } else {
                            env.disabled_builtins.remove(name);
                        }
                    }
                }
                None
            }
            Some(name @ ("setopt" | "unsetopt"))
                if matches!(
                    builder.script_interpreter(),
                    ScriptInterpreter::Program("zsh") | ScriptInterpreter::Unresolved
                ) =>
            {
                let mut modeled = converted.len() > 1;
                if persist {
                    for word in &converted[1..] {
                        let Some(option) = word.word.as_literal().filter(|option| *option != "-m")
                        else {
                            env.zsh_word_split = None;
                            env.zsh_glob_subst = None;
                            modeled = false;
                            break;
                        };
                        let option = option.replace('_', "").to_ascii_lowercase();
                        let (option, on) = match option.strip_prefix("no") {
                            Some(option) => (option, name == "unsetopt"),
                            None => (option.as_str(), name == "setopt"),
                        };
                        let setting = match option {
                            "shwordsplit" => &mut env.zsh_word_split,
                            "globsubst" => &mut env.zsh_glob_subst,
                            _ => {
                                modeled = false;
                                continue;
                            }
                        };
                        *setting = (!conditional || *setting == Some(on)).then_some(on);
                    }
                }
                if modeled
                    && persist
                    && builder.script_interpreter() == ScriptInterpreter::Program("zsh")
                {
                    None
                } else {
                    let (execution, eligible) =
                        self.run_command(builder, env, cmd, converted, stdin);
                    model_eligible |= eligible;
                    execution
                }
            }
            // `shopt` only changes shell behavior. Options that change how
            // this analysis must read the script are tracked; the rest stay
            // an explicit gap rather than a silent no-op.
            Some("shopt") => {
                let mut enable = None;
                for target in &converted[1..] {
                    // Flags may be grouped, as in `-qs`; the last of `-s` and
                    // `-u` decides.
                    if let Some(flags) = target
                        .word
                        .as_literal()
                        .and_then(|word| word.strip_prefix('-'))
                        .filter(|flags| {
                            !flags.is_empty() && flags.chars().all(|flag| "supqo".contains(flag))
                        })
                    {
                        for flag in flags.chars() {
                            match flag {
                                's' => enable = Some(true),
                                'u' => enable = Some(false),
                                _ => {}
                            }
                        }
                        continue;
                    }
                    env.bash_source_search
                        .note_shopt(target, enable, conditional);
                    match target.word.as_literal() {
                        // Only bash has `shopt`; any other shell, including
                        // one Nah cannot name, keeps expanding aliases.
                        Some("expand_aliases") if enable.is_some() => {
                            env.expand_aliases =
                                enable == Some(true) || env.expand_aliases && !env.bash;
                        }
                        Some("nocaseglob") if enable.is_some() => {
                            env.nocaseglob = enable == Some(true);
                        }
                        Some("dotglob") if enable.is_some() => {
                            env.dotglob = enable == Some(true);
                        }
                        Some(option @ ("nullglob" | "failglob")) if enable.is_some() => {
                            let on = enable == Some(true);
                            if option == "nullglob" {
                                env.nullglob = on;
                            } else {
                                env.failglob = on;
                            }
                            // What else a pattern that matches nothing does
                            // under them is not modeled.
                            if on {
                                self.opaque_boundary(
                                    builder,
                                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                                    BoundaryClass::Unresolved,
                                    "shopt option is not modeled",
                                    target.span,
                                );
                            }
                        }
                        // An option Nah cannot read may turn any on.
                        None if enable == Some(true) => {
                            env.glob_ascii_ranges = false;
                            env.nocaseglob = true;
                            env.dotglob = true;
                            env.nocasematch = true;
                            env.nullglob = true;
                            env.failglob = true;
                            self.opaque_boundary(
                                builder,
                                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                                BoundaryClass::Unresolved,
                                "shopt option is not modeled",
                                target.span,
                            );
                        }
                        Some("lastpipe") if enable.is_some() => {
                            env.lastpipe = enable == Some(true);
                        }
                        Some("sourcepath") => {}
                        option => {
                            // A word Nah cannot read may be `-s`, which turns
                            // on the options after it, or `sourcepath`.
                            if option.is_none() && enable.is_none() {
                                env.nullglob = true;
                                env.failglob = true;
                                env.nocasematch = true;
                            }
                            // Preserve the effect model's boundary for this
                            // option; locale evidence also reads it at matches.
                            if option == Some("nocasematch")
                                && let Some(on) = enable
                            {
                                env.nocasematch = on;
                            }
                            if (env.bash || builder.script_interpreter() == ScriptInterpreter::Root)
                                && option == Some("globasciiranges")
                                && let Some(on) = enable
                            {
                                env.glob_ascii_ranges =
                                    on && (!conditional || env.glob_ascii_ranges);
                            } else if option.is_none() {
                                env.glob_ascii_ranges = false;
                            }
                            self.opaque_boundary(
                                builder,
                                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                                BoundaryClass::Unresolved,
                                "shopt option is not modeled",
                                target.span,
                            );
                        }
                    }
                }
                None
            }
            // `printf -v NAME` (or `-vNAME`) writes the formatted output to a
            // variable instead of standard output.
            Some("printf")
                if converted
                    .get(1)
                    .and_then(|word| word.word.as_literal())
                    .is_some_and(|option| option.starts_with("-v")) =>
            {
                let attached = converted[1].word.as_literal().map(|option| &option[2..]);
                let (target, format) = match attached {
                    Some(name) if !name.is_empty() => (Some((name, converted[1].span)), 2),
                    _ => (
                        converted
                            .get(2)
                            .and_then(|target| Some((target.word.as_literal()?, target.span))),
                        3,
                    ),
                };
                if persist && let Some((name, span)) = target {
                    let arguments = converted.get(format..).unwrap_or_default();
                    let value = arguments
                        .iter()
                        .map(|argument| argument.word.as_literal())
                        .collect::<Option<Vec<_>>>()
                        .and_then(|arguments| {
                            literal_output::render(
                                Some("printf"),
                                &arguments,
                                None,
                                self.nest.limits.max_source_bytes,
                            )
                        })
                        .filter(|value| !value.contains('\0'));
                    // The variable holds the bytes its format and arguments
                    // expanded from, so a later use of it is a use of theirs.
                    let producers = arguments
                        .iter()
                        .flat_map(|argument| argument.producers.iter().cloned())
                        .collect();
                    bind_scalar_variable(
                        builder,
                        env,
                        name.to_string(),
                        value,
                        conditional,
                        guarded,
                        span,
                        Vec::new(),
                        producers,
                    );
                }
                None
            }
            Some(command @ ("cd" | "pushd" | "popd")) => {
                if persist {
                    // A `popd` that takes a bottom entry which may be absent
                    // may fail instead, so it may not enter that entry.
                    use super::working_directory::{
                        DirectoryOutcomes, DirectoryStack, StackTail, WorkingDirectory,
                    };
                    let before = WorkingDirectory::read(env);
                    let may_skip_pop = command == "popd"
                        && env.dir_stack.tail.last_entry_may_be_absent()
                        && env.dir_stack.entries.len() == 1;
                    let pop_stays_if_empty =
                        may_skip_pop && env.dir_stack.tail == StackTail::OptionalCurrentDirectory;
                    let implied;
                    // What `cd -` enters, where that is unknown, so a
                    // relative path after it still traces back to it.
                    let mut previous_nodes = Vec::new();
                    // The change fails before it moves anything: `cd -`
                    // with OLDPWD unset, or `popd` with an empty stack.
                    let mut failed = false;
                    let change = directory_change(command, &converted[1..], env.physical_cd);
                    let change = if matches!(change, DirectoryChange::Failed) {
                        failed = true;
                        env.cd_failed = true;
                        DirectoryChange::Keep
                    } else {
                        change
                    };
                    let may_keep_first_target = matches!(change, DirectoryChange::TargetOrKeep(..));
                    let change = match change {
                        DirectoryChange::TargetOrKeep(target, physical) => {
                            DirectoryChange::Target(target, physical)
                        }
                        change => change,
                    };
                    // `cd` with no operand behaves as `cd "$HOME"`, and `cd -`
                    // as `cd "$OLDPWD"`.
                    let implied_by = match change {
                        DirectoryChange::Home(physical) => Some(("HOME", physical)),
                        DirectoryChange::Previous(physical) => Some(("OLDPWD", physical)),
                        _ => None,
                    };
                    let previous = matches!(change, DirectoryChange::Previous(_));
                    let change = if previous
                        && self.parameter_is_set(env, "OLDPWD", None, false) == Some(false)
                    {
                        failed = true;
                        env.cd_failed = true;
                        DirectoryChange::Keep
                    } else if let Some((name, physical)) = implied_by {
                        implied = self.convert_word(
                            builder,
                            env,
                            &WordTok {
                                segs: vec![Seg::Env {
                                    name: name.into(),
                                    quoted: true,
                                }],
                                span: converted[0].span,
                            },
                            false,
                            true,
                        );
                        if previous {
                            previous_nodes.clone_from(&implied.assign_nodes);
                        }
                        directory_target(&implied, physical)
                    } else {
                        match change {
                            // `popd` enters the entry below the top of the
                            // stack; with none it fails and changes nothing.
                            DirectoryChange::Pop(physical) => {
                                match env.dir_stack.entries.as_slice() {
                                    [] if env.dir_stack.tail == StackTail::Complete => {
                                        failed = true;
                                        env.cd_failed = true;
                                        DirectoryChange::Keep
                                    }
                                    [Some(directory), ..] => {
                                        implied = self.convert_word(
                                            builder,
                                            env,
                                            &WordTok {
                                                segs: vec![Seg::Literal {
                                                    text: directory.clone(),
                                                    quoted: true,
                                                }],
                                                span: converted[0].span,
                                            },
                                            false,
                                            true,
                                        );
                                        directory_target(&implied, physical)
                                    }
                                    _ => DirectoryChange::Unknown,
                                }
                            }
                            change => change,
                        }
                    };
                    let change = match change {
                        DirectoryChange::Target(target, _)
                            if env.captured_cwd
                                && crate::paths::directory_change_uses_cwd(
                                    target.word.as_literal().unwrap(),
                                    self.nest.path_platform,
                                ) =>
                        {
                            DirectoryChange::Captured(target)
                        }
                        change => change,
                    };
                    // A change that succeeds sets OLDPWD to the directory it
                    // left, as `$PWD` named it.
                    let left = match env.vars.get("PWD") {
                        Some(entry) => entry.value.clone(),
                        None => env
                            .cwd
                            .clone()
                            .filter(|_| env.cwd_known && env.physical_depth.is_none()),
                    };
                    // `pushd` saves the shell's working directory, which a
                    // `PWD` assignment does not change and a physical `cd`
                    // resolved.
                    let working = if command == "pushd" && env.cwd_known {
                        match (&env.cwd_resource, env.physical_depth) {
                            (Some(cwd), Some(_)) => {
                                let use_site = [self.span_node(builder, converted[0].span)];
                                match crate::models::common::physical_directory(
                                    builder,
                                    &cwd.clone(),
                                    &use_site,
                                ) {
                                    ResourceExpr::Concrete {
                                        identity: ResourceIdentity::FsPath { path },
                                    } => Some(path),
                                    _ => None,
                                }
                            }
                            _ => env.cwd.clone(),
                        }
                    } else {
                        None
                    };
                    let set_oldpwd = |builder: &mut PlanBuilder, env: &mut ShellEnv, may| {
                        bind_scalar_variable(
                            builder,
                            env,
                            "OLDPWD".into(),
                            left.clone(),
                            conditional || may,
                            guarded,
                            converted[0].span,
                            Vec::new(),
                            Vec::new(),
                        );
                        // Bash and dash export the OLDPWD a change sets; zsh
                        // only one it inherited.
                        if !may_be_zsh(builder) {
                            env.exported.insert("OLDPWD".into());
                        }
                    };
                    if !matches!(change, DirectoryChange::Keep) {
                        pwd_follows_cwd(env);
                    }
                    // Whether the change ran and entered its target.
                    let mut entered = false;
                    let mut observed_directory = false;
                    let mut direct_relative_target = None;
                    match change {
                        // `pushd -n` and `popd -n` change only the stack.
                        DirectoryChange::Keep if command != "cd" && !failed => {
                            env.dir_stack = DirectoryStack::unknown();
                            env.directory_choices = None;
                        }
                        DirectoryChange::Keep | DirectoryChange::Failed => {}
                        DirectoryChange::TargetOrKeep(..) => unreachable!(),
                        DirectoryChange::Captured(target) => {
                            entered = true;
                            set_oldpwd(builder, env, may_skip_pop);
                            env.captured_cwd = true;
                            let resource = crate::paths::resolve_fs_word_with_cwd_on_platform(
                                &target.word,
                                env.cwd_resource.clone(),
                                self.nest.path_platform,
                            );
                            env.cwd_resource = Some(resource);
                            // A captured value that is one concrete path is the
                            // directory launched programs start in.
                            env.cwd = match &env.cwd_resource {
                                Some(ResourceExpr::Concrete {
                                    identity: ResourceIdentity::FsPath { path },
                                }) => Some(path.clone()),
                                _ => None,
                            };
                            env.cwd_known = true;
                            env.source_cwd = None;
                            env.runtime_cwd = host_runtime_cwd(
                                env.runtime_cwd.as_deref(),
                                env.cwd.as_deref(),
                                self.nest.path_platform,
                            );
                            let antecedents = self
                                .scope
                                .iter()
                                .copied()
                                .chain(target.assign_nodes.iter().copied())
                                .collect::<Vec<_>>();
                            env.cwd_node = Some(builder.node(
                                ProvenanceKind::SourceSpan {
                                    start: target.span.start,
                                    end: target.span.end,
                                },
                                &antecedents,
                            ));
                        }
                        DirectoryChange::Target(target, physical)
                            if !crate::paths::directory_change_uses_cwd(
                                target.word.as_literal().unwrap(),
                                self.nest.path_platform,
                            ) || env.cwd_known
                                && env.physical_depth.is_none_or(|depth| {
                                    physical_depth_after(depth, target.word.as_literal().unwrap())
                                        .is_some()
                                }) =>
                        {
                            let target_text = target.word.as_literal().unwrap();
                            let lexical = crate::paths::resolve_fs_word_with_cwd_on_platform(
                                &target.word,
                                env.cwd_resource.clone(),
                                self.nest.path_platform,
                            );
                            'change: {
                                // A change the host shows must fail leaves the
                                // shell where it was.
                                let Some((resource, directory_seen)) = self.directory_destination(
                                    builder,
                                    env,
                                    &cmd.assignments,
                                    target,
                                    lexical.clone(),
                                    !previous,
                                ) else {
                                    env.cd_failed = true;
                                    break 'change;
                                };
                                entered = true;
                                observed_directory = directory_seen;
                                set_oldpwd(builder, env, may_skip_pop);
                                let moved = resource != lexical;
                                // A change CDPATH moved elsewhere is not below the
                                // cwd by the target's spelling.
                                let uses_cwd = crate::paths::directory_change_uses_cwd(
                                    target_text,
                                    self.nest.path_platform,
                                ) && !moved;
                                if uses_cwd
                                    && command == "cd"
                                    && !physical
                                    && !previous
                                    && !directory_change::searches_cdpath(target_text)
                                {
                                    direct_relative_target = Some(target_text);
                                }
                                // A physical change marks a new entry point; a
                                // relative logical one moves below the last.
                                env.physical_depth = if physical {
                                    Some(0)
                                } else if uses_cwd {
                                    env.physical_depth
                                        .and_then(|depth| physical_depth_after(depth, target_text))
                                } else {
                                    None
                                };
                                env.cwd = match &resource {
                                    ResourceExpr::Concrete {
                                        identity: ResourceIdentity::FsPath { path },
                                    } => Some(path.clone()),
                                    _ => None,
                                };
                                env.cwd_resource = Some(resource);
                                env.cwd_known = true;
                                env.captured_cwd = false;
                                let antecedents = self
                                    .scope
                                    .iter()
                                    .copied()
                                    .chain(target.assign_nodes.iter().copied())
                                    .chain((uses_cwd || moved).then_some(env.cwd_node).flatten())
                                    .collect::<Vec<_>>();
                                env.cwd_node =
                                    self.nest.tracks_host_context_environment().then(|| {
                                        builder.node(
                                            ProvenanceKind::SourceSpan {
                                                start: target.span.start,
                                                end: target.span.end,
                                            },
                                            &antecedents,
                                        )
                                    });
                                env.source_cwd = if uses_cwd {
                                    env.source_cwd
                                        .as_deref()
                                        .map(|cwd| join_cwd(cwd, target_text))
                                } else {
                                    None
                                };
                                env.runtime_cwd = if uses_cwd {
                                    env.runtime_cwd
                                        .as_deref()
                                        .map(|cwd| join_cwd(cwd, target_text))
                                } else {
                                    host_runtime_cwd(
                                        env.runtime_cwd.as_deref(),
                                        env.cwd.as_deref(),
                                        self.nest.path_platform,
                                    )
                                };
                            }
                        }
                        // Where the change goes is not known, nor whether it
                        // succeeds and sets OLDPWD.
                        DirectoryChange::Target(..)
                        | DirectoryChange::Home(_)
                        | DirectoryChange::Previous(_)
                        | DirectoryChange::Pop(_)
                        | DirectoryChange::Unknown => {
                            set_oldpwd(builder, env, true);
                            env.forget_cwd();
                            // Whatever directory it leaves the shell in stays
                            // the cwd until the next change, so this change
                            // still names it: one relative spelling from it
                            // names one file (`unknown_cwd_spelling`).
                            let antecedents = self
                                .scope
                                .iter()
                                .copied()
                                .chain(previous_nodes)
                                .collect::<Vec<_>>();
                            env.cwd_node = Some(builder.node(
                                ProvenanceKind::SourceSpan {
                                    start: converted[0].span.start,
                                    end: converted[0].span.end,
                                },
                                &antecedents,
                            ));
                        }
                    }
                    // `pushd` puts the directory it left on the stack, and
                    // `popd` takes off the entry it entered. A `cd` that
                    // zsh may push leaves the stack unknown.
                    if entered && command == "cd" && may_be_zsh(builder) {
                        env.dir_stack = DirectoryStack::unknown();
                    } else if entered {
                        if command == "pushd" {
                            if env.dir_stack.tail == StackTail::OptionalCurrentDirectory {
                                env.dir_stack.tail = StackTail::OptionalLast;
                            }
                            env.dir_stack.entries.insert(0, working);
                        } else if command == "popd" && !env.dir_stack.entries.is_empty() {
                            env.dir_stack.entries.remove(0);
                            if may_skip_pop {
                                env.dir_stack.tail = StackTail::Complete;
                            }
                        }
                    }
                    // zsh's PUSHD_IGNORE_DUPS may remove the first entry
                    // equal to its new cwd. Keep the prefix before that entry.
                    if entered
                        && matches!(command, "pushd" | "popd")
                        && may_be_zsh(builder)
                        && let Some(first_possible_duplicate) =
                            env.dir_stack.entries.iter().position(|entry| {
                                entry.is_none() || env.cwd.is_none() || entry == &env.cwd
                            })
                    {
                        if env.dir_stack.tail == StackTail::Complete
                            && matches!(env.dir_stack.entries.as_slice(), [Some(_)])
                        {
                            env.dir_stack.tail = StackTail::OptionalCurrentDirectory;
                        } else {
                            env.dir_stack.entries.truncate(first_possible_duplicate);
                            env.dir_stack.tail = StackTail::Unknown;
                        }
                    }
                    if entered {
                        env.directory_choices = None;
                        if let Some(target) = direct_relative_target {
                            env.carry_relative_directory_choices(
                                &before,
                                target,
                                self.nest.path_platform,
                            );
                        }
                        let after = WorkingDirectory::read(env);
                        let mut outcomes = DirectoryOutcomes::default();
                        let negated = self.source[cmd.span.start as usize..]
                            .trim_start()
                            .starts_with('!');
                        let status_condition = |success: bool| {
                            self.source_condition(
                                builder,
                                effinterp_proto::ByteSpan {
                                    start: cmd.span.start,
                                    end: cmd.span.end,
                                },
                                effinterp_proto::ConditionKind::Branch,
                                u32::from(!success),
                                2,
                                true,
                                true,
                            )
                        };
                        let joined_version_outcomes = may_keep_first_target
                            .then(|| after.clone().join(before.clone(), self.nest.limits));
                        outcomes.add(
                            !negated,
                            after.under(&status_condition(true)),
                            self.nest.limits,
                        );
                        // A directory can exist without the shell being able
                        // to enter it. A status test must keep the path where
                        // the change failed and left the shell where it was.
                        outcomes.add(
                            negated,
                            before.under(&status_condition(false)),
                            self.nest.limits,
                        );
                        if may_skip_pop && !(pop_stays_if_empty && observed_directory) {
                            outcomes.join(self.nest.limits).unwrap().restore(env);
                        }
                        env.directory_outcomes = Some(Box::new(outcomes));
                        // An argv-alternative join observes the cwd directly,
                        // before the surrounding list settles status outcomes.
                        // Leave both shell-version results visible there too.
                        if let Some(joined) = joined_version_outcomes {
                            joined.restore(env);
                        }
                    }
                }
                None
            }
            Some("export") => {
                // `export` is a special builtin: a prefix assignment before it
                // persists in the current shell (`X=$(rev <<< mr) export X`
                // makes X the concealed capture; `X=ls export X` overwrites it
                // transparently), carrying its concealment classification.
                if persist {
                    for assignment in &cmd.assignments {
                        self.bind_shell_assignment(
                            builder,
                            env,
                            assignment,
                            conditional,
                            guarded,
                            false,
                        );
                    }
                }
                let mut operands = 1;
                let mut functions = false;
                let mut unexport = false;
                while let Some(option) = converted
                    .get(operands)
                    .and_then(|target| target.word.as_literal())
                {
                    if option == "--" {
                        operands += 1;
                        break;
                    }
                    if !option.starts_with('-') || option == "-" {
                        break;
                    }
                    functions |= option[1..].contains('f');
                    unexport |= option[1..].contains('n');
                    operands += 1;
                }
                for target in &converted[operands..] {
                    if functions {
                        let Some(name) = target.word.as_literal() else {
                            self.opaque_boundary(
                                builder,
                                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                                BoundaryClass::Unresolved,
                                "exported function name is unresolved",
                                target.span,
                            );
                            continue;
                        };
                        if !env.functions.contains_key(name) {
                            continue;
                        }
                        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
                        let node = self.span_node(builder, target.span);
                        builder.effect(Effect {
                            request_assurance: effinterp_proto::RequestAssurance::Conservative,
                            id: Default::default(),
                            operation: Operation::new("environment.write"),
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
                            provenance: vec![node],
                        });
                        if persist {
                            if unexport {
                                env.exported_functions.remove(name);
                                env.exported_function_nodes.remove(name);
                                env.unexported_function_nodes.insert(name.to_string(), node);
                            } else {
                                env.exported_functions.insert(name.to_string());
                                env.exported_function_nodes.insert(name.to_string(), node);
                                env.unexported_function_nodes.remove(name);
                            }
                        }
                        continue;
                    }
                    // Flags are not variable names: `export -f name` exports
                    // the named function, not a variable called `-f`.
                    self.export_variable(builder, env, target, persist, conditional, guarded);
                    if persist
                        && let Some(name) = target
                            .word
                            .split_assignment()
                            .map(|(name, _)| name.to_string())
                            .or_else(|| {
                                // A bare `export REF` exports the nameref's target.
                                target
                                    .word
                                    .as_literal()
                                    .and_then(|name| env.reference_target(name))
                            })
                    {
                        let name = name.as_str();
                        let assigned = target.word.split_assignment().is_some();
                        // A removal that may not run leaves the name in the
                        // environment, its inherited value still possible.
                        if unexport && !conditional {
                            env.exported.remove(name);
                            env.export_conditions.remove(name);
                            env.unexported.insert(name.to_string());
                            env.unexported_nodes
                                .insert(name.to_string(), self.span_node(builder, target.span));
                        } else if unexport {
                            // Where it ran, the name left the environment.
                            if env.exported.contains(name) {
                                env.export_conditions
                                    .insert(name.to_string(), effinterp_proto::Condition::Widened);
                            }
                        } else {
                            let condition = conditional.then(|| {
                                builder
                                    .current_condition()
                                    .unwrap_or(effinterp_proto::Condition::Widened)
                            });
                            env.mark_exported(name, condition);
                            if assigned || !env.unset.contains(name) {
                                env.unexported.remove(name);
                                env.unexported_nodes.remove(name);
                            }
                        }
                    }
                }
                None
            }
            // `read` fills shell variables from stdin: a variable write and
            // nothing else. The values are input-dependent, so each named
            // variable becomes statically unknown.
            Some(builtin @ ("read" | "mapfile" | "readarray")) => {
                // The command's own stdin redirection (a here-document,
                // here-string or process substitution) feeds its bytes.
                let mut input_producers = env.dispatch_stdin.producers.clone();
                let has_stdin_producers = !input_producers.is_empty();
                // `read <&N` reads descriptor N as `read -u N` does.
                for redir in &cmd.redirs {
                    if redir.named_fd.is_none()
                        && redir.fd.unwrap_or(0) == 0
                        && redir.kind == RedirKind::Dup
                        && let Some(ShellDupTarget::Fd(source) | ShellDupTarget::Move(source)) =
                            redir.dup
                        && let Some(producer) = self.read_input_producer(
                            builder,
                            env,
                            Descriptor::Number(source),
                            redir.span,
                        )
                    {
                        input_producers.push(producer);
                        continue;
                    }
                    if builtin == "read"
                        && !has_stdin_producers
                        && redir.named_fd.is_none()
                        && redir.fd.unwrap_or(0) == 0
                        && (redir.kind == RedirKind::Dup
                            || matches!(redir.kind, RedirKind::In | RedirKind::ReadWrite)
                                && redir.target.as_ref().is_some_and(|target| {
                                    parse::unquoted_literal_text(target).is_none()
                                        && (stdin
                                            .and_then(|input| input.file.as_deref())
                                            .and_then(Word::as_literal)
                                            .is_none()
                                            || !env.dispatch_stdin.converted_targets.contains_key(
                                                &(target.span.start, target.span.end),
                                            ))
                                }))
                    {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                            BoundaryClass::Unresolved,
                            "read input redirection is unresolved",
                            redir.span,
                        );
                    }
                }
                // Without its own input redirection, `read` reads the
                // channel the enclosing compound's stdin is, such as the
                // pipe in `producer | { read line; ...; }` or the
                // redirection in `while read line; do ...; done < <(producer)`,
                // whose bytes the compound hands its first command unread.
                if input_producers.is_empty()
                    && stdin.is_none_or(|stdin| stdin.word.as_literal().is_none())
                    && !converted
                        .iter()
                        .any(|word| word.word.as_literal() == Some("-u"))
                    && !cmd.redirs.iter().any(|redir| {
                        redir.named_fd.is_none()
                            && redir.fd.unwrap_or(match redir.kind {
                                RedirKind::Out | RedirKind::Append => 1,
                                _ => 0,
                            }) == 0
                    })
                    && let Some(producer) =
                        self.read_input_producer(builder, env, Descriptor::Number(0), cmd.span)
                {
                    input_producers.push(producer);
                }
                if builtin == "read" {
                    self.read_builtin(
                        builder,
                        env,
                        converted,
                        stdin,
                        input_producers,
                        persist,
                        conditional,
                        cmd,
                    );
                } else {
                    self.mapfile_builtin(
                        builder,
                        env,
                        converted,
                        stdin,
                        input_producers,
                        persist,
                        conditional,
                    );
                }
                None
            }
            // `local`/`declare`/`typeset`/`readonly` operands that look like
            // assignments bind like bare assignments; a bare `local NAME`
            // declares a fresh (non-environment) variable.
            Some("local") | Some("declare") | Some("typeset") | Some("readonly") => 'declaration: {
                if persist {
                    let local = name == Some("local");
                    let fixed = name == Some("readonly");
                    // `local` outside every function: bash refuses it and
                    // binds nothing; a shell that may be zsh may bind it.
                    let conditional =
                        match (local && !env.in_function()).then(|| top_level_local(builder)) {
                            Some(TopLevelLocal::Refused) => break 'declaration None,
                            Some(TopLevelLocal::Either) => true,
                            Some(TopLevelLocal::Binds) | None => conditional,
                        };
                    // Bash and POSIX shells can refuse a readonly option. Keep
                    // the previous value and what the accepted declaration binds.
                    let operands = &converted[1..];
                    let readonly_options = match builder.script_interpreter() {
                        ScriptInterpreter::Root | ScriptInterpreter::Program("bash") => {
                            Some("aAfp")
                        }
                        ScriptInterpreter::Program("sh" | "dash" | "ash") => Some("p"),
                        _ => None,
                    };
                    let mut accepted = Vec::new();
                    let mut rejected = false;
                    if let Some(readonly_options) = readonly_options.filter(|_| fixed) {
                        let option_count = operands
                            .iter()
                            .map_while(|arg| arg.word.as_literal())
                            .take_while(|text| text.starts_with('-') && *text != "--")
                            .count();
                        for option in &operands[..option_count] {
                            let spelling = option.word.as_literal().unwrap();
                            if spelling == "--help" && readonly_options == "aAfp" {
                                break 'declaration None;
                            }
                            let flags: String = if spelling.starts_with("--") {
                                String::new()
                            } else {
                                spelling[1..]
                                    .chars()
                                    .filter(|flag| readonly_options.contains(*flag))
                                    .collect()
                            };
                            rejected |= flags.len() + 1 != spelling.len();
                            if !flags.is_empty() {
                                let mut option = option.clone();
                                option.word = Word::literal(format!("-{flags}"));
                                accepted.push(option);
                            }
                        }
                        if rejected {
                            self.opaque_boundary(
                                builder,
                                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                                BoundaryClass::Unresolved,
                                "readonly may reject an option before assigning",
                                cmd.span,
                            );
                            accepted.extend_from_slice(&operands[option_count..]);
                        }
                    }
                    let operands = if rejected {
                        accepted.as_slice()
                    } else {
                        operands
                    };
                    let source_operands = first_retained_token
                        .and_then(|index| cmd.words.get(index + 1..))
                        .unwrap_or_default();
                    self.declare_builtin(
                        builder,
                        env,
                        source_operands,
                        operands,
                        local,
                        fixed,
                        conditional,
                        guarded,
                        rejected,
                    );
                    let options = declaration_options(operands);
                    let (mut functions, mut readonly, mut prints) = (false, fixed, false);
                    // The attributes the declaration gives its names and
                    // takes from them: `+l` clears one, and a case attribute
                    // replaces the other. Nothing clears readonly or makes
                    // an array a scalar again.
                    let mut given = BTreeSet::from_iter(fixed.then_some('r'));
                    let mut taken = BTreeSet::new();
                    for option in options {
                        let gives = option.starts_with('-');
                        functions |= gives && option.contains('f');
                        readonly |= gives && option.contains('r');
                        prints |= option.contains('p');
                        for attribute in option[1..].chars() {
                            match (gives, attribute) {
                                (true, 'a' | 'A' | 'i' | 'l' | 'n' | 'r' | 't' | 'u') => {
                                    given.insert(attribute);
                                    taken.remove(&attribute);
                                    let replaced = match attribute {
                                        'l' => Some('u'),
                                        'u' => Some('l'),
                                        _ => None,
                                    };
                                    if let Some(replaced) = replaced {
                                        given.remove(&replaced);
                                        taken.insert(replaced);
                                    }
                                }
                                (false, 'i' | 'l' | 'n' | 't' | 'u') => {
                                    given.remove(&attribute);
                                    taken.insert(attribute);
                                }
                                _ => {}
                            }
                        }
                    }
                    if !rejected && !functions && (!given.is_empty() || !taken.is_empty()) {
                        for target in declaration_targets(&converted[1..]) {
                            if let Some(name) = declaration_operand_name(&target.word)
                                .filter(|name| !name.starts_with(['-', '+']))
                            {
                                let borne = env.attributed.entry(name.to_string()).or_default();
                                borne.retain(|attribute| !taken.contains(attribute));
                                borne.extend(&given);
                                if borne.is_empty() {
                                    env.attributed.remove(name);
                                }
                            }
                        }
                    }
                    // `local` with no name lists the function's variables,
                    // which this walk does not tell from the others.
                    if local
                        && converted[1..].iter().all(|option| {
                            option
                                .word
                                .as_literal()
                                .is_some_and(|option| option.starts_with('-'))
                        })
                    {
                        source_and_eval::expand_sourced_assignments(builder);
                    }
                    // `readonly`, and `-r` on a declaration that binds, fix
                    // the names; `declare -p` with names only prints them. One that
                    // may not run leaves them maybe readonly
                    // (`ShellEnv::readonly_unsure`). A function-scoped `-r`
                    // ends with the call (`CallerBinding::readonly`).
                    if !rejected && readonly && (fixed || functions || !prints) {
                        for target in declaration_targets(&converted[1..]) {
                            if let Some(name) = declaration_operand_name(&target.word)
                                .filter(|name| !name.starts_with(['-', '+']))
                            {
                                if functions {
                                    env.readonly_functions.insert(name.to_string());
                                    for ((_, readonly), _) in env
                                        .function_alternatives
                                        .get_mut(name)
                                        .into_iter()
                                        .flatten()
                                    {
                                        *readonly = true;
                                    }
                                } else if !conditional && !guarded {
                                    env.set_readonly_state(name, ReadonlyState::Readonly);
                                } else if !env.readonly.contains(name) {
                                    env.set_readonly_state(name, ReadonlyState::MaybeReadonly);
                                }
                            }
                        }
                    }
                    if let Some(start) = declaration_exports {
                        for target in &converted[start..] {
                            if let Some(name) = declaration_operand_name(&target.word)
                                .filter(|name| !name.starts_with(['-', '+']))
                            {
                                let condition = conditional.then(|| {
                                    builder
                                        .current_condition()
                                        .unwrap_or(effinterp_proto::Condition::Widened)
                                });
                                env.mark_exported(name, condition);
                                if target.word.split_assignment().is_some()
                                    || !env.unset.contains(name)
                                {
                                    env.unexported.remove(name);
                                    env.unexported_nodes.remove(name);
                                }
                            }
                        }
                    }
                }
                None
            }
            // `unset NAME` clears the variable: later reads see the script's
            // (empty) value, not the environment's.
            Some("unset") => {
                // `unset -f` removes a function and leaves the variable of the
                // same name bound; only plain `unset` and `unset -v` clear one.
                let functions_only = converted[1..]
                    .iter()
                    .map_while(|target| target.word.as_literal())
                    .take_while(|text| text.starts_with('-') && *text != "--")
                    .any(|text| text.contains('f') && !text.contains('v'));
                // `unset -n NAME` removes NAME only when it is a nameref, and
                // then the reference itself rather than its target.
                let references_only = converted[1..]
                    .iter()
                    .map_while(|target| target.word.as_literal())
                    .take_while(|text| text.starts_with('-') && *text != "--")
                    .any(|text| text.contains('n'));
                if persist && functions_only {
                    for name in converted[1..]
                        .iter()
                        .filter_map(|target| target.word.as_literal())
                        .filter(|text| !text.starts_with('-'))
                    {
                        unset_function(env, name, conditional);
                    }
                }
                if persist && !functions_only {
                    for target in &converted[1..] {
                        if let Some(text) = target.word.as_literal()
                            && !text.starts_with('-')
                            && !env.readonly.contains(text)
                        {
                            // `unset 'NAME[SUB]'` removes one element, which
                            // leaves the remaining elements' positions unknown.
                            if let Some((name, _)) =
                                text.strip_suffix(']').and_then(|text| text.split_once('['))
                                && env.arrays.contains_key(name)
                            {
                                // A readonly array keeps every element.
                                if env.readonly.contains(name) {
                                    continue;
                                }
                                env.arrays.insert(
                                    name.to_string(),
                                    ArrayValue::Unknown {
                                        read: Vec::new(),
                                        file_lines: false,
                                        precmd_tail: Vec::new(),
                                    },
                                );
                                continue;
                            }
                            if references_only {
                                if env.vars.get(text).is_some_and(|entry| entry.nameref) {
                                    env.vars.remove(text);
                                    env.unset.insert(text.to_string());
                                }
                                continue;
                            }
                            let Some(resolved) = env.reference_target(text) else {
                                self.opaque_boundary(
                                    builder,
                                    BoundaryReason::UNRESOLVED_SOURCE,
                                    BoundaryClass::Unresolved,
                                    "cyclic or unresolved nameref unset destination",
                                    target.span,
                                );
                                continue;
                            };
                            let text = resolved.as_str();
                            // A name that may be readonly may refuse the unset.
                            let conditional = conditional || env.readonly_unsure.contains(text);
                            // `unset` also drops the attributes `declare` gave.
                            env.value_attributes.remove(text);
                            let may_not_run = conditional || guarded;
                            // A name unset on every path stays unset whether
                            // this unset runs or not: binding it would turn the
                            // established unset into a value that may be set.
                            if may_not_run && env.unset.contains(text) {
                                env.arrays.remove(text);
                                continue;
                            }
                            // An unset that completes branch arms which all
                            // unset the name leaves it unset on every path.
                            let unset_everywhere = unset_scalar_variable(
                                builder,
                                env,
                                text,
                                conditional,
                                guarded,
                                target.span,
                                self.nest.limits.max_value_cardinality,
                            );
                            if !conditional || unset_everywhere {
                                env.exported.remove(text);
                                env.export_conditions.remove(text);
                                env.unexported.insert(text.to_string());
                                env.unset.insert(text.to_string());
                                env.startup_may_set.remove(text);
                                env.unexported_nodes
                                    .insert(text.to_string(), self.span_node(builder, target.span));
                            }
                            env.arrays.remove(text);
                        }
                    }
                }
                None
            }
            // `let EXPR...` assigns in this shell, and so does `((EXPR))`,
            // which the parser reads as the command `(( EXPR`. Each
            // expression that is a list of assignments over known values
            // stores them in order; any other leaves every name it spells
            // unknown, as a value the walk cannot spell does.
            Some("let" | "((") => {
                if persist {
                    for argument in &converted[1..] {
                        self.let_expression(
                            builder,
                            env,
                            argument.word.as_literal(),
                            conditional,
                            guarded,
                            cmd.span,
                        );
                    }
                    if converted.len() > 1
                        && converted[1..]
                            .iter()
                            .any(|argument| argument.word.as_literal().is_none())
                    {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            "let expression is not statically recoverable",
                            cmd.span,
                        );
                    }
                }
                None
            }
            // `shift [N]` drops positional parameters; zsh also shifts named arrays.
            Some("shift") => 'shift: {
                let count_choices = converted.get(1).and_then(|arg| {
                    let [WordPart::Union(counts)] = arg.word.parts.as_slice() else {
                        return None;
                    };
                    if counts.is_empty() {
                        return None;
                    }
                    counts
                        .iter()
                        .map(|word| word.as_literal()?.parse::<usize>().ok())
                        .collect::<Option<Vec<_>>>()
                });
                if persist
                    && count_choices.is_none()
                    && builder.script_interpreter() == ScriptInterpreter::Program("zsh")
                {
                    let mut named = false;
                    for arg in &converted[1..] {
                        match arg.word.as_literal() {
                            Some(name) if env.arrays.contains_key(name) => {
                                env.forget_array_elements(Some(name));
                                named = true;
                            }
                            Some(_) => {}
                            None => {
                                env.forget_array_elements(None);
                                env.positional = None;
                                break 'shift None;
                            }
                        }
                    }
                    if named {
                        break 'shift None;
                    }
                }
                let may_skip = guarded || env.may_skip_in_call(conditional);
                if persist && let Some(pos) = &mut env.positional {
                    let count = converted
                        .get(1)
                        .and_then(|c| c.word.as_literal())
                        .and_then(|t| t.parse().ok())
                        .unwrap_or(1);
                    let counts = count_choices
                        .as_deref()
                        .unwrap_or(std::slice::from_ref(&count));
                    if !pos.shift_counts(
                        counts,
                        count_choices.is_some() && may_skip,
                        MAX_ARGV_VARIANTS,
                    ) {
                        env.positional = None;
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unresolved,
                            "shift counts exceed bounded positional arguments",
                            cmd.span,
                        );
                    }
                }
                None
            }
            // `set` mostly toggles shell options, but the words from `--` or
            // the first non-option operand on replace the positional
            // parameters.
            Some("set") => 'set: {
                if converted
                    .iter()
                    .skip(1)
                    .take_while(|word| word.word.as_literal() != Some("--"))
                    .any(|word| {
                        word.word.as_literal().is_some_and(|text| {
                            text == "noglob" || (text.starts_with(['-', '+']) && text.contains('f'))
                        })
                    })
                {
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                        BoundaryClass::Unsupported,
                        "shell glob options are not modeled",
                        cmd.span,
                    );
                }
                if persist {
                    let words = &converted[1..];
                    let zsh = builder.script_interpreter() == ScriptInterpreter::Program("zsh");
                    let mut i = 0;
                    while let Some(text) = words.get(i).and_then(|c| c.word.as_literal())
                        && text != "--"
                        && (text.starts_with('-') || text.starts_with('+'))
                    {
                        // zsh's -A replaces an array, and +A overwrites its
                        // leading elements. The name is attached or next.
                        if zsh
                            && let Some(at) = text[1..].find(['A', 'o', '-'])
                            && text.as_bytes()[at + 1] == b'A'
                        {
                            let attached = &text[at + 2..];
                            let target = if attached.is_empty() {
                                words.get(i + 1).map(|word| word.word.as_literal())
                            } else {
                                Some(Some(attached))
                            };
                            if let Some(name) = target {
                                env.forget_array_elements(name);
                            }
                            break 'set None;
                        }
                        let on = text.starts_with('-');
                        let option = words.get(i + 1).map(|word| word.word.as_literal());
                        if text[1..].contains('C')
                            || text.contains('o') && option == Some(Some("noclobber"))
                        {
                            env.noclobber = on || conditional && env.noclobber;
                        } else if text.contains('o') && option == Some(None) {
                            env.noclobber = true;
                        }
                        if text[1..].contains('m')
                            || (text.contains('o')
                                && words.get(i + 1).and_then(|c| c.word.as_literal())
                                    == Some("monitor"))
                        {
                            // A conditional option change cannot establish that
                            // job control stops lastpipe on every path.
                            env.job_control = on && (!conditional || env.job_control);
                        }
                        if text[1..].contains('P')
                            || (text.contains('o')
                                && words.get(i + 1).and_then(|c| c.word.as_literal())
                                    == Some("physical"))
                        {
                            env.physical_cd = on;
                        }
                        // Turned off on some paths only, it may still be on.
                        if text[1..].contains('a')
                            || (text.contains('o')
                                && words.get(i + 1).and_then(|c| c.word.as_literal())
                                    == Some("allexport"))
                        {
                            env.allexport = on || conditional && env.allexport;
                        }
                        if text[1..].contains('x')
                            || (text.contains('o')
                                && words.get(i + 1).and_then(|c| c.word.as_literal())
                                    == Some("xtrace"))
                        {
                            env.xtrace = on || conditional && env.xtrace;
                        }
                        if on
                            && (text[1..].contains(['x', 'v'])
                                || (text.contains('o')
                                    && matches!(
                                        words.get(i + 1).and_then(|c| c.word.as_literal()),
                                        Some("xtrace" | "verbose")
                                    )))
                        {
                            env.observes_later_bindings = true;
                        }
                        // Entering POSIX mode turns bash's alias expansion
                        // on. Leaving it may restore an earlier setting, so
                        // expansion stays on, the more protective reading.
                        if on
                            && text.contains('o')
                            && words.get(i + 1).and_then(|c| c.word.as_literal()) == Some("posix")
                        {
                            env.expand_aliases = true;
                        }
                        if text.contains('o') {
                            match words.get(i + 1).map(|c| c.word.as_literal()) {
                                Some(Some("posix")) => {
                                    env.posix_mode = on || conditional && env.posix_mode;
                                }
                                Some(None) => env.posix_mode = true,
                                _ => {}
                            }
                        }
                        // POSIX mode stops `source NAME` falling back to the
                        // working directory. A word Nah cannot read may name
                        // it.
                        if text.contains('o') {
                            env.bash_source_search.note_set_option(
                                words.get(i + 1),
                                on,
                                conditional,
                            );
                        }
                        // `-o OPTION` consumes the next word.
                        i += if text.contains('o') && (!zsh || text.ends_with('o')) {
                            2
                        } else {
                            1
                        };
                    }
                    if words.get(i).is_some() {
                        env.positional_set_changed = Some(true);
                    }
                    match words.get(i).map(|c| c.word.as_literal()) {
                        None => {}
                        Some(Some("--")) => {
                            env.positional =
                                Some(PositionalArguments::new(words[i + 1..].to_vec()));
                        }
                        Some(Some(_)) => {
                            env.positional = Some(PositionalArguments::new(words[i..].to_vec()));
                        }
                        // A symbolic word may expand to options or operands.
                        Some(None) => {
                            env.noclobber = true;
                            env.positional = None;
                            if zsh {
                                env.forget_array_elements(None);
                            }
                        }
                    }
                }
                None
            }
            // `exec [-cl] [-a NAME] CMD` replaces the shell with CMD: analyze
            // CMD as a normal invocation so a wrapper that execs another
            // program nests into it. `exec` with only options and
            // redirections replaces no program and falls through to
            // `redirects`.
            Some("exec") => 'exec: {
                let operands = exec_operands(converted);
                if operands.rejected {
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                        BoundaryClass::Unresolved,
                        "exec may reject an option before replacing the shell",
                        cmd.span,
                    );
                }
                if let Some(start) = operands.start {
                    if operands.clears_environment {
                        // The replaced program starts from an empty
                        // environment, so the shell's exported values do not
                        // reach it; that reset is not modeled.
                        let node = self.span_node(builder, cmd.span);
                        builder.boundary_with_coverage(
                            Boundary {
                                reason: BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                                class: BoundaryClass::Unsupported,
                                scope: effinterp_proto::BoundaryScope::Invocation,
                                affected_resource: None,
                                callee: None,
                                domains: vec![Domain::new("environment")],
                                provenance: vec![node],
                                limit: None,
                                detail: Some(
                                    "exec -c runs the command with an empty environment".into(),
                                ),
                            },
                            CoverageLevel::Partial,
                        );
                    }
                    if !operands.rejected {
                        terminates = Some(Termination::Exec);
                    }
                    let (execution, eligible) =
                        self.run_command(builder, env, cmd, &converted[start..], stdin);
                    model_eligible |= eligible;
                    break 'exec execution;
                }
                None
            }
            Some("exit") => {
                terminates = Some(Termination::Exit);
                None
            }
            Some("return") => {
                if env.sourced || !env.active.is_empty() {
                    terminates = Some(Termination::Return);
                }
                None
            }
            // POSIX `command` suppresses function lookup and runs the operand
            // as an external. `-v`/`-V` only look the name up and do not run it.
            Some("command") => {
                if let Some(rest) = command_wrapper_operand(converted) {
                    // A `hash -p` binding still names the program; only `-p`,
                    // which searches the default PATH, bypasses it.
                    let default_path = converted[1..converted.len() - rest.len()]
                        .iter()
                        .any(|word| word.word.as_literal() == Some("-p"));
                    let mut rest = rest.to_vec();
                    if !default_path
                        && let Some(path) = rest[0]
                            .word
                            .as_literal()
                            .and_then(|name| env.hashed.get(name))
                    {
                        rest[0].word = Word::literal(path);
                    }
                    let (execution, eligible) = if default_path {
                        // bash binds PATH to the standard path while the
                        // operand runs, so neither the script's PATH nor a
                        // prefix assignment selects the program. Like an
                        // unset ambient PATH, the standard one names it.
                        let mut standard = cmd.clone();
                        standard
                            .assignments
                            .retain(|assignment| assignment.name != "PATH");
                        let saved = (
                            env.vars.remove("PATH"),
                            env.unset.remove("PATH"),
                            env.exported.remove("PATH"),
                            env.unexported.remove("PATH"),
                        );
                        let ran = self.run_command(builder, env, &standard, &rest, stdin);
                        if let Some(entry) = saved.0 {
                            env.vars.insert("PATH".to_string(), entry);
                        }
                        for (restore, set) in [
                            (saved.1, &mut env.unset),
                            (saved.2, &mut env.exported),
                            (saved.3, &mut env.unexported),
                        ] {
                            if restore {
                                set.insert("PATH".to_string());
                            }
                        }
                        ran
                    } else {
                        self.run_command(builder, env, cmd, &rest, stdin)
                    };
                    model_eligible |= eligible;
                    execution
                } else {
                    None
                }
            }
            // `source`/`.` runs another file in the current shell environment.
            // Only a caller-admitted repository file may be followed.
            Some("source") | Some(".") => {
                let assignments_from = builder.source_write_count();
                terminates = self.with_prefix_bindings(
                    builder,
                    env,
                    cmd,
                    conditional,
                    guarded,
                    |builder, env| {
                        let recaptured =
                            stdin_after_assignments(stdin, assignments_from, self.nest, builder);
                        let stdin = recaptured.as_ref().or(stdin);
                        self.source_file(builder, env, converted, stdin, persist, conditional)
                    },
                );
                None
            }
            Some("eval") => {
                self.with_prefix_bindings(
                    builder,
                    env,
                    cmd,
                    conditional,
                    guarded,
                    |builder, env| self.eval_builtin(builder, env, cmd, converted, persist),
                );
                None
            }
            // `trap ACTION [SIGNAL...]` defers ACTION — a shell command string —
            // to run when a signal fires. Analyze ACTION as nested shell so a
            // deferred command (`trap 'rm -rf ~' EXIT`) is not dropped. `-` and
            // `''` reset or ignore the trap and carry no effect. A leading `--`
            // ends options, so the action is the word after it.
            Some("trap") => {
                let mut index = 1;
                let mut listing = false;
                let mut rejected = Vec::new();
                while let Some(argument) = converted.get(index) {
                    match argument.word.as_literal() {
                        Some("--") => {
                            index += 1;
                            break;
                        }
                        Some("--help") => {
                            listing = true;
                            break;
                        }
                        Some(flag) if flag.starts_with('-') && flag != "-" => {
                            if flag[1..]
                                .bytes()
                                .all(|option| matches!(option, b'l' | b'p' | b'P'))
                            {
                                listing = true;
                            } else {
                                rejected.push((flag, argument.span));
                            }
                        }
                        _ => break,
                    }
                    index += 1;
                }
                for (flag, span) in rejected.into_iter().filter(|_| !listing) {
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                        BoundaryClass::Unmodeled,
                        &format!("unrecognized flags: {flag}"),
                        span,
                    );
                }
                // Installing an action requires a signal. A numeric first
                // operand is a signal reset in Bash.
                if !listing
                    && let Some([action, _, ..]) = converted.get(index..)
                    && !matches!(action.word.as_literal(), Some(signal) if signal.parse::<u8>().is_ok_and(|n| n <= 64))
                {
                    // The action is walked here, once, but runs later.
                    if persist && !matches!(action.word.as_literal(), Some("-" | "")) {
                        env.observes_later_bindings = true;
                    }
                    match action.word.as_literal() {
                        Some("-") | Some("") => {}
                        Some(code) => {
                            self.nested_shell_source(
                                builder,
                                env,
                                code,
                                action.span,
                                NestedShellMode::Deferred,
                                None,
                            );
                        }
                        None => self.opaque_boundary(
                            builder,
                            BoundaryReason::UNRESOLVED_TRAP_ACTION,
                            BoundaryClass::Unresolved,
                            "trap action not statically recoverable",
                            action.span,
                        ),
                    }
                }
                None
            }
            Some("") => None,
            Some("continue") => {
                crate::shell::observed_producers::record_loop_continue(builder, env);
                None
            }
            Some("umask") => {
                if persist
                    && let Some(value) = converted
                        .iter()
                        .skip(1)
                        .find(|value| !matches!(value.word.as_literal(), Some("-S" | "-p" | "--")))
                {
                    let uncertain = value
                        .word
                        .as_literal()
                        .and_then(|text| u16::from_str_radix(text, 8).ok())
                        .is_none_or(|mask| mask & 0o100 != 0);
                    env.execute_umask_uncertain =
                        uncertain || conditional && env.execute_umask_uncertain;
                }
                None
            }
            Some("ztcp")
                if matches!(
                    builder.script_interpreter(),
                    ScriptInterpreter::Program("zsh") | ScriptInterpreter::Unresolved
                ) =>
            {
                self.zsh_tcp_open(builder, env, cmd, converted, persist, conditional, guarded);
                None
            }
            Some("kill") if env.jobs.last.is_some() && !env.unread_source => {
                let resolved = Self::resolve_job_operands(env, converted);
                let (execution, eligible) = self.run_command(builder, env, cmd, &resolved, stdin);
                model_eligible |= eligible;
                execution
            }
            Some("wait") => {
                self.record_wait_targets(
                    builder,
                    env,
                    cmd,
                    converted,
                    persist,
                    conditional,
                    guarded,
                );
                env.jobs.forget_table();
                None
            }
            Some("disown") if env.jobs.last.is_some() => {
                env.jobs.forget_table();
                if converted.len() == 1 {
                    let (execution, eligible) =
                        self.run_command(builder, env, cmd, converted, stdin);
                    model_eligible |= eligible;
                    execution
                } else {
                    None
                }
            }
            Some("bg" | "fg") if env.jobs.last.is_some() => {
                env.jobs.last = None;
                env.jobs.forget_table();
                let (execution, eligible) = self.run_command(builder, env, cmd, converted, stdin);
                model_eligible |= eligible;
                execution
            }
            Some(builtin) if EFFECTLESS_BUILTINS.contains(&builtin) => None,
            _ => {
                let (execution, eligible) = self.run_command(builder, env, cmd, converted, stdin);
                model_eligible |= eligible;
                execution
            }
        };
        // Work the command launched is only known to have run on success.
        let launched = builder.control_launched();
        let facts = SiteFacts {
            success: launched,
            ..SiteFacts::known(Vec::new())
        };
        (execution, terminates, facts, model_eligible)
    }

    #[inline(never)]
    fn resolve_job_operands(env: &ShellEnv, converted: &[Converted]) -> Vec<Converted> {
        let words = converted
            .iter()
            .map(|arg| arg.word.clone())
            .collect::<Vec<_>>();
        let mut resolved = converted.to_vec();
        if let Some(start) =
            crate::models::sysutils::process_signals::shell_kill_operands(&words, Word::as_literal)
        {
            for arg in resolved.iter_mut().skip(start) {
                if arg
                    .word
                    .as_literal()
                    .is_some_and(|text| text.starts_with('%'))
                    && let Some(launch) = env.jobs.select(&arg.word)
                {
                    arg.word =
                        Word::new(vec![WordPart::Value(ResourceExpr::background_job(launch))]);
                }
            }
        }
        resolved
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn record_wait_targets(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        converted: &[Converted],
        persist: bool,
        conditional: bool,
        guarded: bool,
    ) {
        let Some((operands, output)) = super::job_values::wait_operands(converted) else {
            return;
        };
        let offset = builder.current_source_span_offset();
        let span = effinterp_proto::ByteSpan {
            start: cmd.span.start.saturating_add(offset),
            end: cmd.span.end.saturating_add(offset),
        };
        for arg in converted.iter().skip(operands) {
            if let Some(launch) = env.jobs.select(&arg.word)
                && (!env.unread_source || arg.word.as_literal().is_none())
            {
                let resource = if arg.word.as_literal().is_some() {
                    ResourceExpr::background_job(launch)
                } else {
                    ResourceExpr::background_pid(launch)
                };
                builder.record_background_wait(span, resource);
            }
        }
        if persist && let Some(output) = output {
            // An interrupted or unsuccessful wait can leave this name
            // unset. Even a single operand does not imply assignment.
            let names: std::collections::BTreeSet<_> = match output {
                super::job_values::WaitOutput::Named(name) => [name.to_owned()].into(),
                super::job_values::WaitOutput::Unknown => {
                    let scalars = env
                        .vars
                        .iter()
                        .filter(|(_, entry)| {
                            entry
                                .value
                                .iter()
                                .chain(&entry.conditional_literal)
                                .any(|text| crate::positive_pid(text).is_some())
                                || entry
                                    .word
                                    .iter()
                                    .chain(entry.conditional_word.iter().map(|word| &word.1))
                                    .any(word_holds_pid)
                        })
                        .map(|(name, _)| name.clone());
                    let arrays = env
                        .arrays
                        .iter()
                        .filter(|(_, array)| {
                            array.element_values().any(|arg| word_holds_pid(&arg.word))
                        })
                        .map(|(name, _)| name.clone());
                    scalars.chain(arrays).collect()
                }
            };
            for name in names {
                if let Some(target) = env.reference_target(&name)
                    && !env.readonly.contains(&target)
                {
                    env.forget_array_elements(Some(&target));
                }
                bind_scalar_variable(
                    builder,
                    env,
                    name,
                    None,
                    conditional,
                    guarded,
                    cmd.span,
                    Vec::new(),
                    Vec::new(),
                );
            }
        }
    }

    /// Store what one `let` expression `text` assigns, as bash evaluates it.
    fn let_expression(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        text: Option<&str>,
        conditional: bool,
        guarded: bool,
        span: ShellSpan,
    ) {
        let Some(text) = text.filter(|text| arithmetic::may_assign(text)) else {
            return;
        };
        // A name that is a nameref, an array or readonly does not store the
        // value as a plain variable of that name.
        let plain = |env: &ShellEnv, name: &str| {
            !env.readonly.contains(name)
                && !env.arrays.contains_key(name)
                && !env.vars.get(name).is_some_and(|entry| entry.nameref)
        };
        let assignments = self
            .expand_arithmetic(env, text)
            .and_then(|expanded| arithmetic::arithmetic_assignments(&expanded));
        if let Some(assignments) = assignments {
            for (name, expression) in assignments {
                let value = self
                    .evaluate_arithmetic(env, &expression)
                    .filter(|_| plain(env, &name));
                if !plain(env, &name) {
                    env.arrays.remove(&name);
                }
                bind_scalar_variable(
                    builder,
                    env,
                    name,
                    value.map(|value| value.to_string()),
                    conditional,
                    guarded,
                    span,
                    Vec::new(),
                    Vec::new(),
                );
            }
            return;
        }
        for name in arithmetic::arithmetic_counters(text) {
            let target = env.reference_target(&name).unwrap_or_else(|| name.clone());
            env.arrays.remove(&target);
            bind_scalar_variable(
                builder,
                env,
                target,
                None,
                conditional,
                guarded,
                span,
                Vec::new(),
                Vec::new(),
            );
        }
    }

    /// The text an alias expands to here: aliases are enabled, the name is
    /// aliased, and the shell read the definition on an earlier line.
    fn alias_expansion(&self, env: &ShellEnv, name: &str, span: ShellSpan) -> Option<String> {
        self.alias_chain(env, name, span).map(|(text, _)| text)
    }

    /// The alias text as `alias_expansion` gives it, with the names expanded
    /// to reach it.
    fn alias_chain(
        &self,
        env: &ShellEnv,
        name: &str,
        span: ShellSpan,
    ) -> Option<(String, Vec<String>)> {
        if !env.expand_aliases {
            return None;
        }
        let defined_before = |name: &str| {
            let definition = env.aliases.get(name)?;
            if definition.end == super::ALIAS_IN_EFFECT {
                return Some(definition.text.clone());
            }
            let between = self
                .source
                .get(definition.end as usize..span.start as usize)?;
            between.contains('\n').then(|| definition.text.clone())
        };
        // The first word of an expansion is itself expanded, except an alias
        // already being expanded (`alias a=b b='rm -rf /'`).
        let mut text = defined_before(name)?;
        let mut expanding = vec![name.to_string()];
        loop {
            let trimmed = text.trim_start();
            let (head, rest) = trimmed
                .split_once([' ', '\t'])
                .map_or((trimmed, ""), |(head, rest)| (head, rest));
            if expanding.iter().any(|seen| seen == head) {
                return Some((text, expanding));
            }
            let Some(inner) = defined_before(head) else {
                return Some((text, expanding));
            };
            expanding.push(head.to_string());
            text = if trimmed.len() == head.len() {
                inner
            } else {
                format!("{inner} {rest}")
            };
        }
    }
}

fn command_wrapper_operand(converted: &[Converted]) -> Option<&[Converted]> {
    let mut i = 1;
    let mut lookup = false;
    while i < converted.len() {
        match converted[i].word.as_literal() {
            Some("-v") | Some("-V") => {
                lookup = true;
                i += 1;
            }
            Some("-p") => i += 1,
            Some("--") => {
                i += 1;
                break;
            }
            _ => break,
        }
    }
    if lookup || i >= converted.len() {
        None
    } else {
        Some(&converted[i..])
    }
}

/// Whether the token expands a `:=`/`=` default, which assigns the variable.
pub(super) fn assigns_default(tok: &WordTok) -> bool {
    tok.segs
        .iter()
        .any(|seg| matches!(seg, Seg::Param { default: Some(default), .. } if default.assign))
}

/// A head word spelled from literal text with some of it quoted or escaped.
fn quoted_head(word: &WordTok) -> bool {
    parse::unquoted_literal_text(word).is_none() && parse::command_name_text(word).is_some()
}

#[derive(Default)]
struct ExecOperands {
    start: Option<usize>,
    rejected: bool,
    clears_environment: bool,
    help: bool,
}

fn exec_operands(converted: &[Converted]) -> ExecOperands {
    let mut index = 1;
    let mut operands = ExecOperands::default();
    while let Some(text) = converted.get(index).and_then(|word| word.word.as_literal()) {
        if text == "--" {
            index += 1;
            break;
        }
        if text.len() < 2 || !text.starts_with('-') {
            break;
        }
        if text == "--help" {
            operands.help = true;
            return operands;
        }
        if text.starts_with("--") {
            operands.rejected = true;
            index += 1;
            continue;
        }
        let mut flags = text[1..].chars();
        let mut separate_argv0 = false;
        loop {
            match flags.next() {
                Some('c') => operands.clears_environment = true,
                Some('l') => {}
                // The NAME is attached when this word has more characters.
                Some('a') => {
                    separate_argv0 = flags.as_str().is_empty();
                    break;
                }
                Some(_) => operands.rejected = true,
                None => break,
            }
        }
        index += 1;
        if separate_argv0 {
            operands.rejected |= index == converted.len();
            index += 1;
        }
    }
    operands.start = (index < converted.len()).then_some(index);
    operands
}
