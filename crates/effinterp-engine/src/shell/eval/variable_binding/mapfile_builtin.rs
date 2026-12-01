//! The `mapfile` and `readarray` builtins bind arrays from input lines.

use std::collections::HashMap;

use effinterp_proto::{
    BoundaryClass, BoundaryReason, ByteSpan, ConditionKind, CoverageLevel, Domain, Effect,
    Modality, Operation, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::flow::FlowRef;
use crate::models::StdinValue;
use crate::shell::name_tables::merge_name_tables;
use crate::shell::shell_env::{ArrayValue, ShellEnv};
use crate::shell::{CapturedName, Converted, Shell};
use crate::word::{Word, WordPart};

use super::super::conditional_shell_state::ConditionalShellState;
use super::super::nested_shell_source::NestedShellMode;
use super::super::redirection::{descriptor_read_producer, word_descriptor};
use super::array_assignment::bind_array_variable;

impl Shell<'_> {
    /// `mapfile [-d delim] [-n count] [-O origin] [-s count] [-t] [-u fd]
    /// [-C callback] [-c quantum] [array]` (also spelled `readarray`) binds the
    /// lines it reads to the array, defaulting to MAPFILE. Every option but
    /// `-t` takes a value, and extra operands are ignored. A usage error
    /// may leave the old array intact, but the accepted options and input
    /// still describe a possible binding. Only standard input this shell
    /// can see, or a descriptor it filled with a here-document, has recoverable
    /// bytes. A literal callback and quantum are evaluated when those exact
    /// bytes establish an invocation; dynamic callbacks retain a boundary.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::shell::eval) fn mapfile_builtin(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        converted: &[Converted],
        stdin: Option<&StdinValue>,
        input_producers: Vec<FlowRef>,
        persist: bool,
        conditional: bool,
    ) {
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
        let mut strip = false;
        // The first cause that leaves the stored lines unknown; the array is
        // still written under every one of them.
        let mut unresolved: Option<&'static str> = None;
        // A file the request names as standard input holds lines too.
        let file = stdin.and_then(|stdin| {
            stdin
                .file
                .as_deref()
                .and_then(Word::as_literal)
                .filter(|_| stdin.word.as_literal().is_none())
        });
        let mut file_lines = file.is_some();
        let mut content = stdin.map(|stdin| {
            file.and_then(|path| self.value_list_file_text(builder, path))
                .map_or_else(|| stdin.word.clone(), Word::literal)
        });
        let mut read_producers = input_producers;
        let mut callback = None;
        let mut quantum = 5000usize;
        let mut name: Option<&Converted> = None;
        let mut name_unresolved = false;
        let mut options = true;
        let mut rejected = false;
        let mut index = 1;
        while index < converted.len() {
            let target = &converted[index];
            let prefix = target.word.literal_prefix().to_string();
            if options && prefix == "--" {
                options = false;
                index += 1;
                continue;
            }
            if options && target.word.as_literal() == Some("--help") {
                return;
            }
            if !options || !prefix.starts_with('-') || prefix == "-" {
                // Only the first operand names the array; mapfile ignores the rest.
                options = false;
                if name.is_none() && !name_unresolved {
                    match target.word.as_literal() {
                        Some(_) => name = Some(target),
                        None => name_unresolved = true,
                    }
                }
                index += 1;
                continue;
            }
            if prefix.starts_with("--") {
                rejected = true;
                index += 1;
                continue;
            }
            for (offset, flag) in prefix.char_indices().skip(1) {
                if flag == 't' {
                    strip = true;
                    continue;
                }
                // Every remaining documented option takes a value, attached to
                // the cluster or taken from the next word.
                if !matches!(flag, 'd' | 'n' | 'O' | 's' | 'u' | 'C' | 'c') {
                    rejected = true;
                    continue;
                }
                let value = if offset + 1 < prefix.len() || target.word.parts.len() > 1 {
                    word_after_prefix(&target.word, offset + 1)
                } else {
                    index += 1;
                    match converted.get(index) {
                        Some(value) => value.word.clone(),
                        None => Word::literal(String::new()),
                    }
                };
                match flag {
                    // `-u 0` reads the standard input it was given.
                    'u' if value.as_literal() == Some("0") && stdin.is_some() => {}
                    'u' => {
                        file_lines = false;
                        let descriptor = word_descriptor(&value, env);
                        content = descriptor
                            .and_then(|descriptor| env.descriptors.get(&descriptor))
                            .cloned();
                        read_producers = descriptor
                            .and_then(|descriptor| {
                                descriptor_read_producer(env.redirections.iter(), descriptor)
                            })
                            .into_iter()
                            .collect();
                        if content.is_none() {
                            unresolved.get_or_insert("mapfile reads an unavailable descriptor");
                        }
                    }
                    'C' => {
                        callback = value.as_literal().map(str::to_string);
                        if callback.is_none() {
                            unresolved.get_or_insert("mapfile callback is unresolved");
                        }
                    }
                    // The quantum only paces the callback; it never reshapes the array.
                    'c' => match value.as_literal().and_then(|value| value.parse().ok()) {
                        Some(value) if value > 0 => quantum = value,
                        _ => {
                            unresolved.get_or_insert("mapfile callback quantum is unresolved");
                        }
                    },
                    _ => {
                        unresolved
                            .get_or_insert("mapfile -d, -n, -O or -s reshapes the stored lines");
                    }
                }
                break;
            }
            index += 1;
        }
        if rejected {
            self.opaque_boundary(
                builder,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unresolved,
                "mapfile may reject an option before reading lines",
                converted[0].span,
            );
        }
        if name_unresolved {
            self.opaque_boundary(
                builder,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unresolved,
                "mapfile array name is unresolved",
                converted[0].span,
            );
            return;
        }
        if unresolved.is_none()
            && let Some(callback) = callback.as_deref()
        {
            match content.as_ref().and_then(Word::as_literal) {
                Some(text) => {
                    let mut lines = text
                        .split_inclusive('\n')
                        .enumerate()
                        .skip(quantum - 1)
                        .step_by(quantum)
                        .peekable();
                    let span = converted[0].span;
                    let optional = rejected && lines.peek().is_some();
                    let arms = optional.then(|| {
                        [0, 1].map(|arm| {
                            self.source_condition(
                                builder,
                                ByteSpan {
                                    start: span.start,
                                    end: span.end,
                                },
                                ConditionKind::Dispatch,
                                arm,
                                2,
                                true,
                                false,
                            )
                        })
                    });
                    let before = (optional && persist).then(|| {
                        (
                            ConditionalShellState::new(env),
                            env.name_tables(),
                            env.arrays.clone(),
                            env.unset.clone(),
                            env.readonly.clone(),
                        )
                    });
                    if let Some([accepted, _]) = &arms {
                        builder.push_condition(accepted.clone());
                    }
                    for (index, line) in lines {
                        let source = format!(
                            "{callback} {} {}",
                            crate::operand::quote_shell_operand(&index.to_string()),
                            crate::operand::quote_shell_operand(line),
                        );
                        self.nested_shell_source(
                            builder,
                            env,
                            &source,
                            converted[0].span,
                            if persist {
                                NestedShellMode::Persist
                            } else {
                                NestedShellMode::Child
                            },
                            None,
                        );
                    }
                    if let Some([accepted, rejected]) = arms {
                        if let Some((state, names, arrays, unset, readonly)) = before {
                            let ran = env.name_tables();
                            state.merge_optional_run(
                                builder,
                                env,
                                accepted.clone(),
                                self.nest.limits,
                            );
                            merge_callback_arrays(
                                builder,
                                env,
                                arrays,
                                self.nest.limits.max_shell_words,
                            );
                            merge_name_tables(
                                env,
                                vec![(names, Some(rejected)), (ran, Some(accepted))],
                            );
                            env.unset.retain(|name| unset.contains(name));
                            env.readonly.retain(|name| readonly.contains(name));
                        }
                        builder.pop_condition();
                    }
                }
                None => {
                    unresolved.get_or_insert("mapfile callback input is unresolved");
                }
            }
        }
        if let Some(detail) = unresolved {
            self.opaque_boundary(
                builder,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unresolved,
                detail,
                converted[0].span,
            );
        }
        // MAPFILE is the array mapfile fills when no operand names one.
        let span = name.map_or(converted[0].span, |name| name.span);
        let array = name.map_or_else(
            || "MAPFILE".to_string(),
            |name| name.word.as_literal().unwrap().to_string(),
        );
        let lines = unresolved
            .is_none()
            .then(|| content.as_ref().and_then(Word::as_literal))
            .flatten()
            .map(|text| {
                text.split_inclusive('\n')
                    .map(|line| Converted {
                        pending_assigns: Vec::new(),
                        word: Word::literal(if strip {
                            line.trim_end_matches('\n').to_string()
                        } else {
                            line.to_string()
                        }),
                        raw: line.to_string(),
                        span,
                        assign_nodes: Vec::new(),
                        alts: Vec::new(),
                        unresolved_default_override: false,
                        producers: Vec::new(),
                        unquoted_substitution: false,
                        captured_name: CapturedName::Visible,
                        quoted_substitution: false,
                        expanded_writes: None,
                    })
                    .collect::<Vec<_>>()
            });
        if persist {
            bind_array_variable(
                builder,
                env,
                array.clone(),
                lines.into_iter().collect(),
                false,
                conditional || rejected,
                self.nest.limits.max_shell_words,
            );
            if let Some(ArrayValue::Unknown {
                read,
                file_lines: from_file,
                ..
            }) = env.arrays.get_mut(&array)
            {
                read.extend(read_producers);
                *from_file |= file_lines;
            }
        }
        let mut provenance = vec![self.span_node(builder, span)];
        provenance.extend(
            stdin
                .map(|stdin| stdin.provenance.clone())
                .unwrap_or_default(),
        );
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("environment.write"),
            resource: ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name: array },
            },
            attributes: Default::default(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
    }
}

/// Keep lists from both outcomes of an optional callback. The same bound
/// on alternatives applies as for a conditional array assignment.
fn merge_callback_arrays(
    builder: &mut PlanBuilder,
    env: &mut ShellEnv,
    before: HashMap<String, ArrayValue>,
    max_shell_words: u64,
) {
    let ran = std::mem::replace(&mut env.arrays, before);
    for (name, value) in ran {
        if env.arrays.get(&name) == Some(&value) {
            continue;
        }
        let mut candidates = value.candidates().to_vec();
        if !env.arrays.contains_key(&name) && !candidates.is_empty() {
            candidates.push(Vec::new());
        }
        bind_array_variable(
            builder,
            env,
            name.clone(),
            candidates,
            false,
            true,
            max_shell_words,
        );
        if let Some(ArrayValue::Unknown {
            read, file_lines, ..
        }) = env.arrays.get_mut(&name)
            && let ArrayValue::Unknown {
                read: more,
                file_lines: from_file,
                ..
            } = value
        {
            read.extend(more);
            read.sort();
            read.dedup();
            *file_lines |= from_file;
        }
    }
}

/// The word left after a literal option cluster of `offset` bytes.
fn word_after_prefix(word: &Word, offset: usize) -> Word {
    let mut parts = word.parts.clone();
    if let Some(WordPart::Literal(text)) = parts.first_mut() {
        let rest = text[offset.min(text.len())..].to_string();
        if rest.is_empty() {
            parts.remove(0);
        } else {
            *text = rest;
        }
    }
    Word::new(parts)
}
