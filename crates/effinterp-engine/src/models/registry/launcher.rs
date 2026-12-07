//! Declarative argv parsing shared by language launchers. The parser assigns
//! syntax roles only; each named Rust frontend retains source and runtime
//! semantics.

use effinterp_model_schema::{
    LauncherAttachmentDeclaration, LauncherFrontendDeclaration, LauncherGrammarDeclaration,
    LauncherOperandRoleDeclaration, LauncherOptionClassDeclaration, LauncherOptionDeclaration,
};
use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::args::strip_literal_prefix;
use crate::word::Word;

use super::super::InvocationCtx;

/// PowerShell's host stops looking for switches at a script or at a command
/// that consumes the remaining arguments. The declaration still reads any
/// raw command tail from the original argv.
pub(super) fn powershell_option_scope(
    argv: &[Word],
    value_flags: &[&str],
) -> (usize, Option<usize>) {
    let mut index = 1;
    while let Some(word) = argv.get(index) {
        if matches!(word.as_literal(), Some("-?" | "/?")) {
            return (index + 1, Some(index));
        }
        let prefix = word.literal_prefix();
        if prefix == "--" {
            return ((index + 2).min(argv.len()), None);
        }
        if !prefix.starts_with('-') || prefix == "-" {
            return (index + 1, None);
        }
        let (name, attached) = prefix
            .split_once('=')
            .map_or((prefix, false), |(name, _)| (name, true));
        let name = name.to_ascii_lowercase();
        let selector = matches!(name.as_str(), "-cwa" | "-commandwithargs")
            || ["-command", "-file"]
                .iter()
                .any(|selector| name.len() >= 2 && selector.starts_with(&name));
        let encoded = name == "-ec"
            || name.len() >= 2 && "-encodedcommand".starts_with(&name) && name.starts_with("-e");
        let value = selector
            || encoded
            || value_flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case(&name));
        index += if value && !attached { 2 } else { 1 };
        if selector {
            break;
        }
    }
    (index.min(argv.len()), None)
}

#[derive(Clone)]
pub(crate) struct LauncherArgument {
    pub(crate) index: u32,
    pub(crate) word: Word,
}

#[derive(Clone)]
pub(crate) struct LauncherOption {
    pub(crate) index: u32,
    pub(crate) name: String,
    pub(crate) class: LauncherOptionClassDeclaration,
    pub(crate) value: Option<LauncherArgument>,
    pub(crate) raw: Word,
}

pub(crate) enum LauncherBoundary {
    UnreviewedOption(LauncherArgument),
    UnexpectedOperand(LauncherArgument),
}

pub(crate) struct LauncherInvocation {
    pub(crate) options: Vec<LauncherOption>,
    pub(crate) inline_source: Option<LauncherArgument>,
    pub(crate) module: Option<LauncherArgument>,
    pub(crate) preloads: Vec<LauncherArgument>,
    pub(crate) cwd: Option<LauncherArgument>,
    pub(crate) script: Option<LauncherArgument>,
    pub(crate) program_arguments: Vec<LauncherArgument>,
    pub(crate) boundaries: Vec<LauncherBoundary>,
}

impl LauncherInvocation {
    fn new() -> Self {
        Self {
            options: Vec::new(),
            inline_source: None,
            module: None,
            preloads: Vec::new(),
            cwd: None,
            script: None,
            program_arguments: Vec::new(),
            boundaries: Vec::new(),
        }
    }
}

pub(crate) fn parse(grammar: &LauncherGrammarDeclaration, argv: &[Word]) -> LauncherInvocation {
    let mut invocation = LauncherInvocation::new();
    let ipython = grammar.frontend == LauncherFrontendDeclaration::Python
        && super::super::pyexec::is_ipython(argv);
    let mut index = 1;
    let mut flags_done = false;
    let mut program_arguments = None;
    let mut ipython_operand = None;

    while index < argv.len() {
        if flags_done {
            if ipython {
                ipython_operand = ipython_operand.or(Some(index));
                break;
            }
            if grammar.frontend == LauncherFrontendDeclaration::R {
                break;
            }
            assign_operand(grammar, argv, index, &mut invocation);
            break;
        }

        let matched = exact_option(grammar, &argv[index]).or_else(|| {
            if ipython {
                // Traitlets accepts explicit name=value, including -c=CODE.
                let (name, _) = argv[index].literal_prefix().split_once('=')?;
                let rule = grammar.options.iter().find(|rule| {
                    ipython_takes_value(rule)
                        && rule.names.iter().any(|candidate| candidate == name)
                })?;
                let value = strip_literal_prefix(&argv[index], name.len() + 1);
                Some((rule, name.to_string(), Some(value)))
            } else {
                clustered_option(grammar, &argv[index])
                    .or_else(|| attached_option(grammar, &argv[index]))
            }
        });
        let Some((rule, name, attached)) = matched else {
            if ipython {
                if ipython_option(&argv[index]) {
                    invocation
                        .boundaries
                        .push(LauncherBoundary::UnreviewedOption(LauncherArgument {
                            index: index as u32,
                            word: argv[index].clone(),
                        }));
                } else {
                    ipython_operand.get_or_insert(index);
                }
                index += 1;
                continue;
            }
            if grammar.frontend != LauncherFrontendDeclaration::R
                && (invocation.inline_source.is_some() || invocation.module.is_some())
            {
                break;
            }
            assign_operand(grammar, argv, index, &mut invocation);
            break;
        };

        let option_index = index;
        let value = if takes_value(rule.class) || ipython && ipython_takes_value(rule) {
            match attached {
                Some(word) => Some(LauncherArgument {
                    index: option_index as u32,
                    word,
                }),
                // Node's print option may stand alone beside eval. A later
                // option is never the source argument of either flag.
                None if accepts_separate(rule.attachment)
                    && !(ipython && argv.get(index + 1).is_some_and(ipython_option))
                    && !(grammar.frontend == LauncherFrontendDeclaration::Node
                        && rule.class == LauncherOptionClassDeclaration::InlineSource
                        && argv
                            .get(index + 1)
                            .is_some_and(|word| word.literal_prefix().starts_with('-'))) =>
                {
                    argv.get(index + 1).map(|word| {
                        index += 1;
                        LauncherArgument {
                            index: index as u32,
                            word: word.clone(),
                        }
                    })
                }
                None => None,
            }
        } else {
            None
        };
        let option = LauncherOption {
            index: option_index as u32,
            name,
            class: rule.class,
            value: value.clone(),
            raw: argv[option_index].clone(),
        };

        match rule.class {
            LauncherOptionClassDeclaration::InlineSource => {
                if invocation.inline_source.is_none() || ipython && value.is_some() {
                    invocation.inline_source = value.clone();
                    if grammar.frontend != LauncherFrontendDeclaration::R {
                        program_arguments = Some(index + 1);
                    }
                }
            }
            LauncherOptionClassDeclaration::ModuleSelector => {
                if invocation.module.is_none() || ipython && value.is_some() {
                    invocation.module = value.clone();
                    program_arguments = Some(index + 1);
                }
            }
            LauncherOptionClassDeclaration::Preload => {
                if let Some(value) = value.clone() {
                    invocation.preloads.push(value);
                }
            }
            LauncherOptionClassDeclaration::Chdir => invocation.cwd = value.clone(),
            LauncherOptionClassDeclaration::EndOfOptions => {
                flags_done = true;
                if grammar.frontend == LauncherFrontendDeclaration::R {
                    program_arguments = Some(index + 1);
                }
            }
            LauncherOptionClassDeclaration::Unreviewed => {
                invocation
                    .boundaries
                    .push(LauncherBoundary::UnreviewedOption(LauncherArgument {
                        index: option_index as u32,
                        word: argv[option_index].clone(),
                    }));
            }
            LauncherOptionClassDeclaration::Value
            | LauncherOptionClassDeclaration::SyntaxCheck
            | LauncherOptionClassDeclaration::Inert
            | LauncherOptionClassDeclaration::RubyoptDisable
            | LauncherOptionClassDeclaration::RubyoptWarning => {}
        }
        invocation.options.push(option);
        index += 1;
    }

    if let Some(index) = ipython_operand
        && invocation.inline_source.is_none()
        && invocation.module.is_none()
    {
        assign_operand(grammar, argv, index, &mut invocation);
    } else if let Some(start) = program_arguments {
        invocation.program_arguments = launcher_arguments(argv, start);
    }
    invocation
}

pub(in crate::models) fn ipython_option(word: &Word) -> bool {
    word.literal_prefix().starts_with('-')
        && !word.as_literal().is_some_and(|text| {
            let number = &text[1..];
            let (integer, final_digits) = number.split_once('.').unwrap_or(("", number));
            number.is_empty()
                || text.contains(' ')
                || (!final_digits.is_empty()
                    && integer
                        .bytes()
                        .chain(final_digits.bytes())
                        .all(|b| b.is_ascii_digit()))
        })
}

fn ipython_takes_value(rule: &LauncherOptionDeclaration) -> bool {
    // Traitlets uses an optional value for options that are both flags and aliases.
    rule.attachment != LauncherAttachmentDeclaration::LookupOnly
        && (takes_value(rule.class)
            || rule.class == LauncherOptionClassDeclaration::Inert
                && rule.attachment == LauncherAttachmentDeclaration::Either)
}

pub(crate) fn apply(
    grammar: &LauncherGrammarDeclaration,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) {
    if grammar.frontend == LauncherFrontendDeclaration::Python
        && super::super::pyexec::is_ipython(ctx.argv)
    {
        match ctx.argv.get(1).and_then(Word::as_literal) {
            Some("help") => return,
            Some("profile" | "kernel" | "locate" | "history") => {
                crate::models::common::opaque_source(
                    builder,
                    model_node,
                    "IPython subcommand behavior is not modeled",
                );
                return;
            }
            _ => {}
        }
    }
    let invocation = parse(grammar, ctx.argv);
    match grammar.frontend {
        LauncherFrontendDeclaration::Python => {
            super::super::pyexec::apply(builder, ctx, model_node, &invocation)
        }
        LauncherFrontendDeclaration::Node => {
            super::super::nodeexec::apply(builder, ctx, model_node, &invocation)
        }
        LauncherFrontendDeclaration::Ruby => {
            super::super::rubyexec::apply(builder, ctx, model_node, &invocation, grammar)
        }
        LauncherFrontendDeclaration::Php => {
            super::super::phpexec::apply(builder, ctx, model_node, &invocation)
        }
        LauncherFrontendDeclaration::R => {
            super::super::rexec::apply(builder, ctx, model_node, &invocation)
        }
    }
}

fn assign_operand(
    grammar: &LauncherGrammarDeclaration,
    argv: &[Word],
    index: usize,
    invocation: &mut LauncherInvocation,
) {
    if (argv[index].as_literal() == Some("-")
        && grammar
            .operands
            .contains(&LauncherOperandRoleDeclaration::StdinProgram))
        || grammar
            .operands
            .contains(&LauncherOperandRoleDeclaration::Script)
    {
        invocation.script = Some(LauncherArgument {
            index: index as u32,
            word: argv[index].clone(),
        });
        invocation.program_arguments = launcher_arguments(argv, index + 1);
    } else {
        invocation
            .boundaries
            .push(LauncherBoundary::UnexpectedOperand(LauncherArgument {
                index: index as u32,
                word: argv[index].clone(),
            }));
        if grammar
            .operands
            .contains(&LauncherOperandRoleDeclaration::ProgramArguments)
        {
            invocation.program_arguments = launcher_arguments(argv, index);
        }
    }
}

fn launcher_arguments(argv: &[Word], start: usize) -> Vec<LauncherArgument> {
    argv.iter()
        .enumerate()
        .skip(start)
        .map(|(index, word)| LauncherArgument {
            index: index as u32,
            word: word.clone(),
        })
        .collect()
}

fn exact_option<'a>(
    grammar: &'a LauncherGrammarDeclaration,
    word: &Word,
) -> Option<(&'a LauncherOptionDeclaration, String, Option<Word>)> {
    let literal = word.as_literal()?;
    grammar.options.iter().find_map(|rule| {
        rule.names
            .iter()
            .find(|name| name.as_str() == literal)
            .filter(|_| accepts_separate(rule.attachment))
            .map(|name| (rule, name.clone(), None))
    })
}

fn attached_option<'a>(
    grammar: &'a LauncherGrammarDeclaration,
    word: &Word,
) -> Option<(&'a LauncherOptionDeclaration, String, Option<Word>)> {
    grammar
        .options
        .iter()
        .filter(|rule| {
            matches!(
                rule.attachment,
                LauncherAttachmentDeclaration::Attached | LauncherAttachmentDeclaration::Either
            ) && (word.as_literal().is_some()
                || rule.class == LauncherOptionClassDeclaration::InlineSource)
        })
        .flat_map(|rule| rule.names.iter().map(move |name| (rule, name)))
        .filter_map(|(rule, name)| {
            let value = strip_attached_value(word, name)?;
            Some((rule, name, value))
        })
        .max_by_key(|(_, name, _)| name.len())
        .map(|(rule, name, value)| (rule, name.clone(), takes_value(rule.class).then_some(value)))
}

fn clustered_option<'a>(
    grammar: &'a LauncherGrammarDeclaration,
    word: &Word,
) -> Option<(&'a LauncherOptionDeclaration, String, Option<Word>)> {
    let prefix = word.literal_prefix().strip_prefix('-')?;
    if prefix.starts_with('-') {
        return None;
    }
    let mut offset = 1;
    for option in prefix.chars() {
        let name = format!("-{option}");
        let rule = grammar.options.iter().find(|rule| {
            rule.attachment == LauncherAttachmentDeclaration::ClusteredTail
                && rule.names.contains(&name)
        })?;
        offset += option.len_utf8();
        if takes_value(rule.class) {
            let value = strip_literal_prefix(word, offset);
            return Some((rule, name, (!value.parts.is_empty()).then_some(value)));
        }
        if rule.class != LauncherOptionClassDeclaration::Inert {
            return Some((rule, name, None));
        }
    }
    None
}

fn strip_attached_value(word: &Word, name: &str) -> Option<Word> {
    let prefix = word.literal_prefix();
    let consumed = if name.starts_with("--") {
        let expected = format!("{name}=");
        prefix.starts_with(&expected).then_some(expected.len())?
    } else {
        if !prefix.starts_with(name) {
            return None;
        }
        if prefix.len() == name.len() && word.parts.len() == 1 {
            return None;
        }
        name.len()
    };
    Some(strip_literal_prefix(word, consumed))
}

fn accepts_separate(attachment: LauncherAttachmentDeclaration) -> bool {
    matches!(
        attachment,
        LauncherAttachmentDeclaration::Separate
            | LauncherAttachmentDeclaration::ClusteredTail
            | LauncherAttachmentDeclaration::Either
    )
}

fn takes_value(class: LauncherOptionClassDeclaration) -> bool {
    matches!(
        class,
        LauncherOptionClassDeclaration::InlineSource
            | LauncherOptionClassDeclaration::Value
            | LauncherOptionClassDeclaration::ModuleSelector
            | LauncherOptionClassDeclaration::Preload
            | LauncherOptionClassDeclaration::Chdir
    )
}
