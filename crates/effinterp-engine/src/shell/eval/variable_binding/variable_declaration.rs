//! Shell variable declarations and the case and integer attributes they leave.

use effinterp_proto::{BoundaryClass, BoundaryReason};

use crate::builder::PlanBuilder;
use crate::shell::lex::{Seg, WordTok};
use crate::shell::shell_env::ShellEnv;
use crate::shell::{CapturedName, Converted, Shell, WordExpansion, parse};
use crate::word::{Word, WordPart};

use super::array_assignment::bind_array_variable;
use super::bind_scalar_variable;

/// The case `declare -l` or `declare -u` applies to a declared value.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum CaseAttribute {
    #[default]
    None,
    Lower,
    Upper,
}

/// The value attributes a variable keeps after `declare`: every later
/// assignment to it converts case or evaluates arithmetic.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::shell) struct DeclaredValueAttributes {
    pub(super) case: CaseAttribute,
    pub(super) integer: bool,
}

/// The attributes a declaration leaves on a variable that held `base`.
/// `-l` lower-cases and `-u` upper-cases a value on assignment, `-i`
/// evaluates it as arithmetic, and a `+` form clears its letter. Holding both
/// case attributes converts nothing.
fn declared_attributes(
    operands: &[Converted],
    base: DeclaredValueAttributes,
) -> DeclaredValueAttributes {
    let mut lower = None;
    let mut upper = None;
    let mut integer = None;
    for option in operands
        .iter()
        .map_while(|arg| arg.word.as_literal())
        .take_while(|word| word.starts_with(['-', '+']) && *word != "--")
    {
        let set = option.starts_with('-');
        for letter in option[1..].chars() {
            match letter {
                'l' => lower = Some(set),
                'u' => upper = Some(set),
                'i' => integer = Some(set),
                _ => {}
            }
        }
    }
    let lower = lower.unwrap_or(base.case == CaseAttribute::Lower);
    let upper = upper.unwrap_or(base.case == CaseAttribute::Upper);
    DeclaredValueAttributes {
        case: match (lower, upper) {
            (true, false) => CaseAttribute::Lower,
            (false, true) => CaseAttribute::Upper,
            _ => CaseAttribute::None,
        },
        integer: integer.unwrap_or(base.integer),
    }
}

/// bash converts the value character by character, so each literal run of a
/// word converts independently of the parts it cannot see.
pub(super) fn convert_declared_case(word: &mut Word, attribute: CaseAttribute) {
    if attribute == CaseAttribute::None {
        return;
    }
    for part in &mut word.parts {
        if let WordPart::Literal(text) | WordPart::Glob(text) = part {
            *text = match attribute {
                CaseAttribute::Lower => text.to_lowercase(),
                CaseAttribute::Upper => text.to_uppercase(),
                CaseAttribute::None => continue,
            };
        }
    }
}

impl Shell<'_> {
    /// `local`/`declare`/`typeset`/`readonly`: operands shaped like
    /// assignments bind normally. A bare `local NAME` starts a fresh empty
    /// variable, so later reads are not environment reads; bare
    /// `declare`/`readonly` names leave an existing (possibly environment)
    /// value in place and are not bound.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::shell::eval) fn declare_builtin(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        source_operands: &[WordTok],
        operands: &[Converted],
        local: bool,
        conditional: bool,
        guarded: bool,
        rejected: bool,
    ) {
        let conditional = conditional || rejected;
        let nameref = operands
            .iter()
            .take_while(|arg| {
                arg.word
                    .as_literal()
                    .is_some_and(|word| word.starts_with('-'))
            })
            .any(|arg| {
                arg.word
                    .as_literal()
                    .is_some_and(|word| word[1..].contains('n'))
            });
        // `declare -f`/`-F` name functions and `-p` prints; neither changes a
        // variable's attributes.
        let lists = operands
            .iter()
            .map_while(|arg| arg.word.as_literal())
            .take_while(|word| word.starts_with(['-', '+']) && *word != "--")
            .any(|word| word[1..].contains(['f', 'F', 'p']));
        // `local`, and `declare`/`typeset` without `-g` inside a function,
        // start a fresh function-local variable without the caller's
        // attributes, and their attributes end with the call.
        let function_scoped = local
            || !env.local_frames.is_empty()
                && !operands
                    .iter()
                    .map_while(|arg| arg.word.as_literal())
                    .take_while(|word| word.starts_with('-') && *word != "--")
                    .any(|word| word[1..].contains('g'));
        let attributes_of = |env: &ShellEnv, name: &str| {
            let base = if function_scoped {
                DeclaredValueAttributes::default()
            } else {
                env.value_attributes.get(name).copied().unwrap_or_default()
            };
            declared_attributes(operands, base)
        };
        let mut attributed = Vec::new();
        let mut represented_source = vec![false; source_operands.len()];
        let mut tokens = Vec::new();
        for target in operands {
            let represented_in_source = source_operands.iter().enumerate().find(|(index, tok)| {
                !represented_source[*index]
                    && tok.span == target.span
                    && (parse::split_shell_assignment(tok).is_some()
                        || (local && parse::unquoted_literal_text(tok).is_some()))
            });
            if let Some((index, tok)) = represented_in_source {
                represented_source[index] = true;
                tokens.push((tok.clone(), None));
            } else if let Some(text) = target.word.as_literal() {
                tokens.push((
                    WordTok {
                        segs: vec![Seg::Literal {
                            text: text.to_string(),
                            quoted: false,
                        }],
                        span: target.span,
                    },
                    Some(target),
                ));
            }
        }
        for (represented, tok) in represented_source.into_iter().zip(source_operands) {
            if !represented {
                tokens.push((tok.clone(), None));
            }
        }

        enum DeclarationValue {
            Scalar(Converted),
            Array(WordExpansion),
        }
        // Expand every operand before binding any declaration, so references
        // use the command's entry values even when an earlier operand rebinds them.
        let mut declarations = Vec::new();
        for (tok, target) in tokens {
            if let Some(name) = parse::split_shell_assignment(&tok)
                .map(|assign| assign.name)
                .or_else(|| {
                    parse::unquoted_literal_text(&tok).filter(|text| !text.starts_with(['-', '+']))
                })
            {
                let attributes = attributes_of(env, &name);
                attributed.push((name, attributes));
            }
            let attributes = attributed.last().map(|(_, attributes)| *attributes);
            let case_attribute = attributes.map_or(CaseAttribute::None, |a| a.case);
            if let Some(assign) = parse::split_shell_assignment(&tok) {
                if case_attribute != CaseAttribute::None {
                    self.record_shell_locale_match(
                        builder,
                        env,
                        tok.span,
                        "shell_declared_case",
                        crate::locale_match::LocaleCategory::CharacterType,
                    );
                }
                let value = if let [Seg::ArrayLit { source, span }] = assign.value.segs.as_slice() {
                    let mut expansion = self.expand_array_literal(builder, env, source, *span);
                    for element in expansion.variants.iter_mut().flatten() {
                        convert_declared_case(&mut element.word, case_attribute);
                    }
                    DeclarationValue::Array(expansion)
                } else {
                    let mut converted = self.convert_word(builder, env, &assign.value, false, true);
                    if let Some(target) = target {
                        converted.assign_nodes.extend(&target.assign_nodes);
                        converted.producers.extend(target.producers.iter().cloned());
                    }
                    let written = converted.word.clone();
                    convert_declared_case(&mut converted.word, case_attribute);
                    // The attribute computes a value the source does not spell,
                    // so using it as a command head hides the program name.
                    if converted.word != written {
                        converted.captured_name = CapturedName::Hidden;
                    }
                    DeclarationValue::Scalar(converted)
                };
                declarations.push((assign, value, attributes.is_some_and(|a| a.integer)));
            } else if local
                && let Some(text) = parse::unquoted_literal_text(&tok)
                && !text.starts_with('-')
            {
                let value = WordTok {
                    segs: Vec::new(),
                    span: tok.span,
                };
                let mut converted = self.convert_word(builder, env, &value, false, true);
                if let Some(target) = target {
                    converted.assign_nodes.extend(&target.assign_nodes);
                    converted.producers.extend(target.producers.iter().cloned());
                }
                declarations.push((
                    parse::ShellAssignment {
                        name: text,
                        subscript: None,
                        value,
                        append: false,
                        span: tok.span,
                    },
                    DeclarationValue::Scalar(converted),
                    false,
                ));
            }
        }
        // An attribute a declaration may not have set converts no later
        // assignment. A function-scoped variable's attributes hold only for
        // the call: the caller's return when it does.
        if !lists {
            for (name, attributes) in attributed {
                let saved = env.value_attributes.get(&name).copied();
                let scoped = match env.attribute_frames.last_mut() {
                    Some(frame) if function_scoped => {
                        frame.entry(name.clone()).or_insert(saved);
                        true
                    }
                    _ => false,
                };
                if function_scoped && !scoped
                    || conditional
                    || guarded
                    || attributes == DeclaredValueAttributes::default()
                {
                    env.value_attributes.remove(&name);
                } else {
                    env.value_attributes.insert(name, attributes);
                }
            }
        }
        let (conditional, guarded) = if local {
            (false, false)
        } else {
            (conditional, guarded)
        };
        for (assign, value, integer) in declarations {
            if local && let Some(frame) = env.local_frames.last_mut() {
                frame.entry(assign.name.clone()).or_insert_with(|| {
                    (
                        env.vars.get(&assign.name).cloned(),
                        env.arrays.get(&assign.name).cloned(),
                    )
                });
            }
            if (local || nameref)
                && !env.readonly.contains(&assign.name)
                && let Some(entry) = env.vars.get_mut(&assign.name)
            {
                entry.nameref = false;
            }
            match value {
                DeclarationValue::Scalar(mut converted) => {
                    // The builtin evaluates each integer value as it binds it,
                    // after the operands before it have updated the shell.
                    if integer {
                        let written = converted.word.clone();
                        converted.word = self.declared_integer(env, &converted.word);
                        if converted.word != written {
                            converted.captured_name = CapturedName::Hidden;
                        }
                    }
                    if nameref {
                        let target = converted.word.as_literal().filter(|target| {
                            target
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                                && target
                                    .chars()
                                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
                        });
                        if target.is_none() || conditional {
                            self.opaque_boundary(
                                builder,
                                BoundaryReason::UNRESOLVED_SOURCE,
                                BoundaryClass::Unresolved,
                                "conditional or non-scalar nameref target",
                                assign.span,
                            );
                        }
                        bind_scalar_variable(
                            builder,
                            env,
                            assign.name.clone(),
                            target.map(str::to_string),
                            conditional,
                            guarded,
                            assign.span,
                            converted.assign_nodes,
                            converted.producers,
                        );
                        if let Some(entry) = env.vars.get_mut(&assign.name) {
                            entry.nameref = true;
                        }
                        continue;
                    }
                    if assign.subscript.is_some() {
                        self.bind_array_element(
                            builder,
                            env,
                            &assign,
                            converted,
                            conditional,
                            guarded,
                        );
                    } else {
                        self.bind_scalar_assignment(
                            builder,
                            env,
                            &assign,
                            converted,
                            conditional,
                            guarded,
                            None,
                            rejected,
                        );
                    }
                }
                DeclarationValue::Array(expansion) => {
                    bind_array_variable(
                        builder,
                        env,
                        assign.name.clone(),
                        expansion.variants,
                        assign.append,
                        conditional,
                        self.nest.limits.max_shell_words,
                    );
                }
            }
            if local && let Some(entry) = env.vars.get_mut(&assign.name) {
                entry.script_set = true;
            }
        }
    }
}
