//! Which value a parameter expansion selects, and how a literal transform changes it.

use effinterp_proto::{BoundaryClass, BoundaryReason};

use crate::builder::PlanBuilder;
use crate::flow::FlowRef;
use crate::shell::bash_variable::{BashShell, assign_startup_bash_default, startup_bash_reading};
use crate::shell::lex::{ParamTransform, Seg, ShellSpan, WordTok};
use crate::shell::shell_env::ShellEnv;
use crate::shell::{PendingAssign, SHELL_INTERNAL_VARS, Shell, lex};
use crate::word::{Word, WordPart};

use super::super::source_and_eval::note_expanded_assignments;
use super::pathname_expansion::expand_unquoted_globs;
use super::{MAX_PARAMETER_DEFAULT_MARKERS, WordConversion, WordConversionMode};

impl Shell<'_> {
    /// Expand a modified parameter, reading its binding even when an alternate
    /// word supplies the bytes that reach the result.
    pub(super) fn expand_parameter_segment(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        tok: &WordTok,
        seg: &Seg,
        mode: WordConversionMode,
        conversion: &mut WordConversion,
    ) {
        let Seg::Param {
            name,
            default,
            transform,
            quoted,
            ..
        } = seg
        else {
            unreachable!();
        };
        let WordConversion {
            pending_assigns,
            parts,
            unquoted_expansions,
            assign_nodes,
            alts,
            unresolved_default_override,
            producers,
        } = conversion;
        let WordConversionMode {
            expand_variable_patterns,
            resolve_transforms,
        } = mode;
        let positional = name.parse::<u32>().ok();
        let binding_name = positional
            .is_none()
            .then(|| env.reference_target(name))
            .flatten();
        let is_set = default.as_ref().and_then(|default| {
            self.default_parameter_is_set(builder, env, name, positional, default.colon)
        });
        // The ordinary variable expansion records the read and
        // value provenance itself when this arm selects it.
        let expands_variable = positional.is_none()
            && is_set == Some(true)
            && default.as_ref().is_some_and(|default| !default.alternate)
            && transform.is_none();
        // The name is read either way. Its value is used unless an alternate
        // word stands in for it or the shell establishes the name is unset.
        let uses_binding_value = default.as_ref().map_or_else(
            || self.parameter_is_set(env, name, positional, false) != Some(false),
            |default| !default.alternate && is_set != Some(false),
        );
        let retains_value_bytes = !matches!(transform, Some(ParamTransform::Length));
        if positional.is_none()
            && !self.names_script_source(env, name)
            && !expands_variable
            && let Some(producer) = self.record_environment_read(builder, env, name, tok.span)
            && uses_binding_value
            && retains_value_bytes
        {
            producers.push(producer);
        }
        // `${!NAME}` names another variable, but the shell can report
        // the original value if it is not a valid name.
        if uses_binding_value
            && matches!(transform, Some(ParamTransform::Indirect))
            && env.sourced_assignments.is_none()
            && let Some(entry) = env.vars.get(name)
        {
            let named = entry.producers_in_condition(builder, &env.chain_held);
            note_expanded_assignments(builder, &named);
        }
        if uses_binding_value
            && !matches!(transform, Some(ParamTransform::Indirect))
            && !expands_variable
            && let Some(entry) = binding_name.as_ref().and_then(|name| env.vars.get(name))
        {
            let observed = entry.producers_in_condition(builder, &env.chain_held);
            crate::shell::observed_producers::record_loop_read(
                env.loop_reads.as_ref(),
                name,
                &observed,
            );
            // A length depends on the binding without carrying its bytes.
            if retains_value_bytes {
                producers.extend(observed);
            }
        }
        if let Some(transform) = transform
            && resolve_transforms
        {
            let value = self.parameter_literal(env, name, positional);
            // `${!NAME}` also reads the variable NAME's value names.
            if matches!(transform, ParamTransform::Indirect)
                && let Some(target) = &value
                && let Some(producer) = self.record_environment_read(builder, env, target, tok.span)
            {
                producers.push(producer);
            }
            parts.push(
                value
                    .and_then(|value| {
                        apply_parameter_transform(value, transform, |name| {
                            self.parameter_literal(env, name, name.parse().ok())
                        })
                    })
                    .map(WordPart::Literal)
                    .unwrap_or(WordPart::Unknown),
            );
            return;
        }
        let Some(default) = default else {
            parts.push(WordPart::Unknown);
            return;
        };
        let uncertain_binding = (is_set.is_none() && positional.is_none() && transform.is_none())
            .then(|| binding_name.as_ref().and_then(|name| env.vars.get(name)))
            .flatten()
            .filter(|entry| {
                let conditional_unknown = entry.value.is_none()
                    && entry.word.is_none()
                    && entry.conditional_literal.is_none()
                    && entry.producers_condition.is_some();
                entry.script_may_set
                    && (!entry.may.is_empty()
                        || entry.may_be_unset
                        || entry.unresolved_default_override
                        || conditional_unknown)
            })
            .map(|entry| {
                let conditional_unknown = entry.value.is_none()
                    && entry.word.is_none()
                    && entry.conditional_literal.is_none()
                    && entry.producers_condition.is_some();
                (
                    entry.may.clone(),
                    entry.may_be_unset,
                    entry.unresolved_default_override
                        || conditional_unknown
                        || entry.word.as_ref().is_some_and(|word| {
                            word.finite_alternatives(
                                self.nest.limits.max_value_cardinality as usize,
                            )
                            .map_or_else(
                                || word.as_literal().is_none(),
                                |alternatives| {
                                    alternatives
                                        .iter()
                                        .any(|alternative| alternative.as_literal().is_none())
                                },
                            )
                        }),
                )
            });
        if let Some((known_values, may_be_unset, unknown_override)) = uncertain_binding
            && !default.error
        {
            let selects_default = |set: bool| set == default.alternate;
            let default_needed = known_values
                .iter()
                .any(|value| selects_default(!default.colon || !value.is_empty()))
                || may_be_unset && selects_default(false)
                || unknown_override;
            let expanded = (default_needed && default.quoted_literal.is_none())
                .then(|| {
                    if default
                        .word
                        .match_indices("${")
                        .nth(MAX_PARAMETER_DEFAULT_MARKERS)
                        .is_some()
                    {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            "nested parameter default word exceeds the analysis depth",
                            tok.span,
                        );
                        None
                    } else {
                        lex::lex_parameter_word(&default.word, *quoted, tok.span).map(|word| {
                            self.convert_word(builder, env, &word, expand_variable_patterns, true)
                        })
                    }
                })
                .flatten();
            let default_word = if !default_needed {
                Word::literal("")
            } else if let Some(literal) = &default.quoted_literal {
                if *quoted {
                    Word::literal(literal)
                } else {
                    Word::new(vec![WordPart::Unknown])
                }
            } else {
                expanded
                    .as_ref()
                    .map(|expanded| expanded.word.clone())
                    .unwrap_or_else(|| Word::new(vec![WordPart::Unknown]))
            };
            let mut alternatives = Vec::new();
            for value in known_values {
                let set = !default.colon || !value.is_empty();
                let word = if selects_default(set) {
                    default_word.clone()
                } else if default.alternate {
                    Word::literal("")
                } else {
                    Word::literal(value)
                };
                Word::push_alternative(&mut alternatives, word);
            }
            if may_be_unset {
                let word = if selects_default(false) {
                    default_word.clone()
                } else {
                    Word::literal("")
                };
                Word::push_alternative(&mut alternatives, word);
            }
            if unknown_override {
                Word::push_alternative(&mut alternatives, default_word);
                Word::push_alternative(&mut alternatives, Word::new(vec![WordPart::Unknown]));
            }
            let result = if alternatives.len() == 1 {
                alternatives.pop().unwrap()
            } else {
                Word::new(vec![WordPart::Union(alternatives)])
            };
            if let Some(expanded) = expanded {
                pending_assigns.extend(expanded.pending_assigns);
                assign_nodes.extend(expanded.assign_nodes);
                producers.extend(expanded.producers);
            }
            if default.assign {
                pending_assigns.push(PendingAssign {
                    name: name.clone(),
                    word: result.clone(),
                    span: tok.span,
                });
            }
            if tok.segs.len() == 1 {
                alts.extend(
                    result
                        .finite_alternatives(self.nest.limits.max_value_cardinality as usize)
                        .into_iter()
                        .flatten()
                        .filter_map(|word| {
                            word.as_literal()
                                .filter(|value| !value.is_empty())
                                .map(str::to_string)
                        }),
                );
                *unresolved_default_override |= unknown_override;
            }
            let mut value = result.parts;
            if expand_variable_patterns && !quoted {
                let mixed_whitespace = Word::new(value.clone())
                    .finite_alternatives(self.nest.limits.max_value_cardinality as usize)
                    .is_some_and(|alternatives| {
                        alternatives.iter().any(|alternative| {
                            alternative.parts.iter().any(|part| {
                                matches!(part, WordPart::Literal(text)
                                    if text.contains([' ', '\t', '\n']))
                            })
                        })
                    });
                if mixed_whitespace {
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                        BoundaryClass::Unsupported,
                        "field splitting in a mixed unquoted expansion",
                        tok.span,
                    );
                }
                expand_unquoted_globs(&mut value, false, self.nest.path_platform);
                unquoted_expansions.push(parts.len()..parts.len() + value.len());
            }
            parts.extend(value);
            return;
        }
        if is_set == Some(default.alternate) && !default.error {
            if let Some(literal) = &default.quoted_literal {
                // A lone unquoted expansion goes through the argv splitter,
                // which has lost the quote boundaries inside the alternate.
                parts.push(if *quoted {
                    WordPart::Literal(literal.clone())
                } else {
                    WordPart::Unknown
                });
                return;
            }
            if default
                .word
                .match_indices("${")
                .nth(MAX_PARAMETER_DEFAULT_MARKERS)
                .is_some()
            {
                self.opaque_boundary(
                    builder,
                    BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                    BoundaryClass::Unsupported,
                    "nested parameter default word exceeds the analysis depth",
                    tok.span,
                );
                parts.push(WordPart::Unknown);
                return;
            }
            let Some(word) = lex::lex_parameter_word(&default.word, *quoted, tok.span) else {
                parts.push(WordPart::Unknown);
                return;
            };
            let expanded = self.convert_word(builder, env, &word, expand_variable_patterns, true);
            pending_assigns.extend(expanded.pending_assigns);
            if default.assign && positional.is_none() {
                pending_assigns.push(PendingAssign {
                    name: name.clone(),
                    word: expanded.word.clone(),
                    span: tok.span,
                });
            }
            if tok.segs.len() == 1 {
                alts.extend(expanded.alts);
                *unresolved_default_override |= expanded.unresolved_default_override;
            }
            assign_nodes.extend(expanded.assign_nodes);
            producers.extend(expanded.producers);
            parts.extend(expanded.word.parts);
            return;
        }
        if default.alternate && is_set == Some(false) {
            return;
        }
        if is_set == Some(true) && !default.alternate {
            let mut value = if let Some(index) = positional {
                let argument = if index == 0 {
                    env.argv0.as_deref().map(std::borrow::Cow::Borrowed)
                } else {
                    env.positional
                        .as_ref()
                        .and_then(|args| args.argument(index as usize - 1))
                };
                let Some(argument) = argument else {
                    parts.push(WordPart::Unknown);
                    return;
                };
                assign_nodes.extend(&argument.assign_nodes);
                producers.extend(argument.producers.iter().cloned());
                if tok.segs.len() == 1 {
                    alts.extend(argument.alts.iter().cloned());
                    *unresolved_default_override |= argument.unresolved_default_override;
                }
                argument.word.parts.clone()
            } else {
                let expanded =
                    self.expand_variable(builder, env, name, tok.span, tok.segs.len() == 1);
                assign_nodes.extend(expanded.assign_nodes);
                producers.extend(expanded.producers);
                alts.extend(expanded.alts);
                *unresolved_default_override |= expanded.unresolved_default_override;
                expanded.parts
            };
            if expand_variable_patterns && !quoted {
                if value.iter().any(|part| {
                    matches!(
                        part, WordPart::Literal(text) if text.contains([' ', '\t', '\n'])
                    )
                }) {
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                        BoundaryClass::Unsupported,
                        "field splitting in a mixed unquoted expansion",
                        tok.span,
                    );
                }
                expand_unquoted_globs(&mut value, false, self.nest.path_platform);
                unquoted_expansions.push(parts.len()..parts.len() + value.len());
            }
            parts.extend(value);
            return;
        }
        if default.error && self.expansion_established_to_fail(env, name) {
            env.failed_expansion = true;
        }
        // An inherited input still names the environment read
        // even when the plan cannot select a value or a default.
        let inherited =
            (is_set.is_none() && positional.is_none() && !default.alternate && !env.unread_source)
                .then(|| env.reference_target(name))
                .flatten()
                .filter(|target| {
                    !env.arrays.contains_key(target)
                        && env.vars.get(target).is_none_or(|entry| {
                            !entry.script_set
                                && !entry.script_may_set
                                && startup_bash_reading(target, entry).is_none()
                        })
                });
        parts.push(inherited.map_or(WordPart::Unknown, WordPart::Env));
        // A shell that may not be bash assigns the default where it
        // inherited BASH unset; bash keeps its own path.
        if default.assign
            && positional.is_none()
            && is_plain_default_word(&default.word)
            && let Some(entry) = env.vars.get_mut(name)
            && startup_bash_reading(name, entry) == Some(BashShell::Possibly)
        {
            assign_startup_bash_default(entry, &default.word);
        }
        if tok.segs.len() == 1 {
            if !default.word.is_empty() && default.quoted_literal.is_none() {
                alts.push(default.word.clone());
                *unresolved_default_override = true;
            }
            if positional.is_none()
                && let Some(entry) = env.vars.get(name)
            {
                // An empty value runs no command.
                alts.extend(entry.may.iter().filter(|value| !value.is_empty()).cloned());
                *unresolved_default_override |= entry.unresolved_default_override;
            }
        }
    }

    /// Rewrite a parameter segment before dispatch when ordinary variable
    /// expansion can retain its value or identify the name it reads.
    pub(super) fn rewrite_parameter_segment(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        seg: &Seg,
        span: ShellSpan,
        resolve_transforms: bool,
        producers: &mut Vec<FlowRef>,
    ) -> Option<Seg> {
        // `${!REF}` whose REF holds a variable name expands exactly as
        // that variable does, host environment included.
        match seg {
            Seg::Param {
                name,
                default,
                transform: Some(ParamTransform::Indirect),
                quoted,
                ..
            } if resolve_transforms && default.as_ref().is_none_or(|default| default.error) => {
                match self
                    .parameter_literal(env, name, name.parse().ok())
                    .filter(|target| {
                        target.chars().next().is_some_and(lex::is_name_start)
                            && target.chars().all(lex::is_name_char)
                    }) {
                    Some(target) => {
                        if let Some(producer) =
                            self.record_environment_read(builder, env, name, span)
                        {
                            producers.push(producer);
                        }
                        Some(Seg::Env {
                            name: target,
                            quoted: *quoted,
                        })
                    }
                    None => None,
                }
            }
            // `${NAME:0}` is the whole value, and `${NAME%/}` names the
            // same path as the value: when the value is not a literal the
            // transform cannot run, so the expansion is the value itself.
            Seg::Param {
                name,
                default: None,
                transform: Some(transform),
                quoted,
                ..
            } if resolve_transforms
                && name.chars().next().is_some_and(lex::is_name_start)
                && match transform {
                    ParamTransform::Substring {
                        offset: 0,
                        length: None,
                    } => true,
                    ParamTransform::RemoveSuffix {
                        pattern,
                        star: false,
                        ..
                    } => !pattern.is_empty() && pattern.bytes().all(|byte| byte == b'/'),
                    _ => false,
                }
                && self.parameter_literal(env, name, None).is_none() =>
            {
                Some(Seg::Env {
                    name: name.clone(),
                    quoted: *quoted,
                })
            }
            // `${ARRAY:?}` and `${ARRAY[0]:?}` check element 0, which
            // `$ARRAY` expands to.
            Seg::Param {
                name,
                default: Some(default),
                transform: None,
                quoted,
                ..
            } if default.error && !env.vars.contains_key(name) && env.arrays.contains_key(name) => {
                Some(Seg::Env {
                    name: name.clone(),
                    quoted: *quoted,
                })
            }
            _ => None,
        }
    }

    /// A command substitution the parameter parser could not walk may affect any domain.
    pub(super) fn parameter_substitution_boundary(&self, builder: &mut PlanBuilder, tok: &WordTok) {
        if !tok.segs.iter().any(|seg| {
            matches!(
                seg,
                Seg::Param {
                    unwalked_substitution: true,
                    ..
                } | Seg::UnwalkedParamSub
            )
        }) {
            return;
        }
        self.unwalked_expansion_boundary(
            builder,
            tok.span,
            "command substitution in parameter expansion is not analyzed",
        );
    }

    /// Defaults require an observed binding or an observed absence. An
    /// environment snapshot may contain only the names requested so far.
    pub(super) fn default_parameter_is_set(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        name: &str,
        positional: Option<u32>,
        colon: bool,
    ) -> Option<bool> {
        if let Some(index) = positional {
            return match index {
                0 if !colon => env.argv0.as_ref().map(|_| true),
                0 => env
                    .argv0
                    .as_ref()?
                    .word
                    .as_literal()
                    .map(|value| !value.is_empty()),
                index => env
                    .positional
                    .as_ref()?
                    .argument_is_set(index as usize - 1, colon),
            };
        }
        let name = env.reference_target(name)?;
        if !env.vars.contains_key(&name) && env.arrays.contains_key(&name) {
            return self.parameter_is_set(env, &name, None, colon);
        }
        if env
            .vars
            .get(&name)
            .and_then(|entry| startup_bash_reading(&name, entry))
            == Some(BashShell::Certainly)
        {
            return Some(true);
        }
        if env.unset.contains(&name) {
            return (!env.startup_may_set.contains(&name)).then_some(false);
        }
        if let Some(entry) = env.vars.get(&name) {
            return entry
                .literal_in_condition(builder, &env.chain_held)
                .map(|value| !colon || !value.is_empty());
        }
        (!env.unread_source
            && self.nest.environment_is_closed()
            && !shell_sets_initial_value(&name))
        .then_some(false)
    }

    /// Whether `NAME` in a modified expansion, as in `${BASH_SOURCE%/*}`, is
    /// the path of the file being run or sourced, which `${BASH_SOURCE}`
    /// expands to where the engine reads files.
    fn names_script_source(&self, env: &ShellEnv, name: &str) -> bool {
        name == "BASH_SOURCE"
            && self.nest.resolver.is_some()
            && !env.vars.contains_key(name)
            && !env.arrays.contains_key(name)
    }

    /// A parameter literal comes from the tracked binding, positional argument, or script source.
    pub(in crate::shell::eval) fn parameter_literal(
        &self,
        env: &ShellEnv,
        name: &str,
        positional: Option<u32>,
    ) -> Option<String> {
        if let Some(index) = positional {
            let arg = match index {
                0 => std::borrow::Cow::Borrowed(env.argv0.as_deref()?),
                index => env.positional.as_ref()?.argument(index as usize - 1)?,
            };
            return arg.word.as_literal().map(str::to_string);
        }
        if self.names_script_source(env, name) {
            return env
                .script_source
                .clone()
                .or_else(|| Some(env.argv0.as_ref()?.word.as_literal()?.to_string()));
        }
        let target = env.reference_target(name)?;
        // An array name stands for its element 0.
        if !env.vars.contains_key(&target)
            && let Some(array) = env.arrays.get(&target)
        {
            return match array.definite()?.first() {
                Some(element) => element.word.as_literal().map(str::to_string),
                None => Some(String::new()),
            };
        }
        if env.unset.contains(&target) {
            return Some(String::new());
        }
        if let Some(entry) = env.vars.get(&target) {
            return entry.script_set.then(|| entry.value.clone()).flatten();
        }
        if !self.nest.tracks_host_context_environment() {
            return None;
        }
        Some(
            self.nest
                .context
                .and_then(|context| context.env.get(&target))
                .cloned()
                .unwrap_or_default(),
        )
    }

    /// Whether `${NAME:?}` or `${NAME?}` is established to fail: the host
    /// showed NAME unset when the shell started, nothing in the call or the
    /// shell's startup files may have set it since, and the shell itself
    /// never sets it. A value the walk does not track may still have been
    /// given to any other name, so this claims only that one command fails,
    /// never that the shell stops.
    pub(in crate::shell::eval) fn expansion_established_to_fail(
        &self,
        env: &ShellEnv,
        name: &str,
    ) -> bool {
        !env.unread_source
            && env.reference_target(name).as_deref() == Some(name)
            && env
                .vars
                .get(name)
                .is_none_or(|entry| !entry.script_set && !entry.script_may_set)
            && !env.arrays.contains_key(name)
            && env.unset.contains(name)
            && !env.startup_may_set.contains(name)
            && !shell_sets_initial_value(name)
            && self
                .nest
                .host_environment_context()
                .is_some_and(|context| context.env_unset.contains(name))
    }

    /// Whether `name` is set, where the script itself established it: an
    /// `unset` or an assignment of a value on every path to here. A name
    /// only the host environment shows is not decided, since the agent's
    /// shell may hold a variable the host does not.
    pub(in crate::shell) fn script_established_set(
        &self,
        env: &ShellEnv,
        name: &str,
    ) -> Option<bool> {
        let target = env.reference_target(name)?;
        let by_script = env.unset.contains(target.as_str())
            || env
                .vars
                .get(target.as_str())
                .is_some_and(|entry| entry.script_set);
        by_script
            .then(|| self.parameter_is_set(env, name, None, false))
            .flatten()
    }

    /// An unknown shell value gives `None`. The colon form also requires a non-empty value.
    pub(in crate::shell::eval) fn parameter_is_set(
        &self,
        env: &ShellEnv,
        name: &str,
        positional: Option<u32>,
        colon: bool,
    ) -> Option<bool> {
        let target = env.reference_target(name)?;
        let name = target.as_str();
        if let Some(index) = positional {
            let argument = match index {
                0 => env.argv0.as_deref().map(Some),
                index => {
                    let args = env.positional.as_ref()?;
                    let index = index as usize - 1;
                    let Some(definite) = args.definite() else {
                        return args.argument_is_set(index, colon);
                    };
                    Some(definite.get(index))
                }
            };
            return match argument? {
                Some(argument) => Some(!colon || argument.word.as_literal() != Some("")),
                None => Some(false),
            };
        }
        // An array name is set when its element 0 is.
        if !env.vars.contains_key(name)
            && let Some(array) = env.arrays.get(name)
        {
            return match array.definite()?.first() {
                Some(element) if colon => element.word.as_literal().map(|value| !value.is_empty()),
                Some(_) => Some(true),
                None => Some(false),
            };
        }
        if env
            .vars
            .get(name)
            .and_then(|entry| startup_bash_reading(name, entry))
            == Some(BashShell::Certainly)
        {
            return Some(true);
        }
        if env.unset.contains(name) {
            return (!env.startup_may_set.contains(name)).then_some(false);
        }
        if let Some(entry) = env.vars.get(name)
            && (entry.script_set || self.nest.independent_environment.get())
        {
            return entry
                .value
                .as_ref()
                .map(|value| !colon || !value.is_empty());
        }
        if env.vars.contains_key(name) {
            return None;
        }
        // Without a host environment the shell's inherited names are unknown,
        // and a wrapper may have injected any name it does not show.
        if !self.nest.tracks_host_context_environment()
            || self.nest.injected_environment_node_for(name).is_some()
        {
            return None;
        }
        match self.nest.context.and_then(|context| context.env.get(name)) {
            Some(value) => Some(!colon || !value.is_empty()),
            None => Some(false),
        }
    }
}

/// Whether a parameter default word is literal text that needs no
/// expansion or quote removal.
fn is_plain_default_word(word: &str) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+:,@%".contains(c))
}

/// Shell-provided initial values prevent absence in the host snapshot from proving a name unset.
pub(in crate::shell) fn shell_sets_initial_value(name: &str) -> bool {
    SHELL_INTERNAL_VARS.contains(&name)
        || name.starts_with("BASH")
        || matches!(
            name,
            "COLUMNS"
                | "COMP_WORDBREAKS"
                | "DIRSTACK"
                | "EPOCHREALTIME"
                | "EPOCHSECONDS"
                | "GROUPS"
                | "HISTCMD"
                | "HISTFILE"
                | "HISTFILESIZE"
                | "HISTSIZE"
                | "LINES"
                | "MAIL"
                | "MAILCHECK"
                | "OPTERR"
                | "PATH"
                | "PS1"
                | "PS2"
                | "PS3"
                | "PS4"
                | "SRANDOM"
                | "_"
        )
}

/// `lookup` reads the variable an indirect expansion names.
pub(in crate::shell::eval) fn apply_parameter_transform(
    value: String,
    transform: &ParamTransform,
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    Some(match transform {
        ParamTransform::Indirect => lookup(&value)?,
        // Characters beyond ASCII count by the shell's locale.
        ParamTransform::Length | ParamTransform::Substring { .. } if !value.is_ascii() => {
            return None;
        }
        ParamTransform::Length => value.len().to_string(),
        ParamTransform::Substring { offset, length } => {
            let end = match *length {
                None => value.len(),
                Some(length) if length >= 0 => offset.saturating_add(usize::try_from(length).ok()?),
                // Counting back past the offset is an expansion error.
                Some(length) => value
                    .len()
                    .checked_sub(usize::try_from(length.unsigned_abs()).ok()?)
                    .filter(|end| end >= offset)?,
            };
            value
                .get(*offset.min(&value.len())..end.min(value.len()))
                .unwrap_or_default()
                .to_string()
        }
        ParamTransform::RemovePrefix {
            pattern,
            star: false,
            ..
        } => value
            .strip_prefix(pattern)
            .map(str::to_string)
            .unwrap_or(value),
        ParamTransform::RemovePrefix {
            pattern,
            star: true,
            longest,
        } => if *longest {
            value.rsplit_once(pattern.as_str())
        } else {
            value.split_once(pattern.as_str())
        }
        .map_or(value.clone(), |(_, rest)| rest.to_string()),
        ParamTransform::RemoveSuffix {
            pattern,
            star: false,
            ..
        } => value
            .strip_suffix(pattern)
            .map(str::to_string)
            .unwrap_or(value),
        ParamTransform::RemoveSuffix {
            pattern,
            star: true,
            longest,
        } => if *longest {
            value.split_once(pattern.as_str())
        } else {
            value.rsplit_once(pattern.as_str())
        }
        .map_or(value.clone(), |(kept, _)| kept.to_string()),
        ParamTransform::Replace {
            pattern,
            replacement,
            all: true,
        } => value.replace(pattern, replacement),
        ParamTransform::Replace {
            pattern,
            replacement,
            all: false,
        } => value.replacen(pattern, replacement, 1),
        ParamTransform::CaseModify {
            upper,
            all,
            pattern,
        } => {
            let mut modified = String::with_capacity(value.len());
            for (index, character) in value.chars().enumerate() {
                // The pattern is tested against each single character.
                let selected = (*all || index == 0)
                    && pattern.as_deref().is_none_or(|pattern| {
                        pattern.len() == character.len_utf8() && pattern.starts_with(character)
                    });
                if !selected {
                    modified.push(character);
                } else if !character.is_ascii() {
                    // Case mapping beyond ASCII depends on the shell's locale.
                    return None;
                } else if *upper {
                    modified.push(character.to_ascii_uppercase());
                } else {
                    modified.push(character.to_ascii_lowercase());
                }
            }
            modified
        }
    })
}
