use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::strip_literal_prefix;
use crate::models::common::arg_node;
use crate::word::{Word, WordPart};

use super::super::ArchivePattern;
use super::command_options::TarCommandOptions;
use super::environment::{tar_environment_read, tar_option_words};
use super::option_effects::TarOptionFiles;
use super::options::{Action, Arity, long_option, short_option};
use super::{TarDialect, TarMode, tar_option_boundary};

/// A member operand keeps the working directory and recursion in force at its argv position.
pub(super) type TarMemberOperand = (u32, Word, Option<ResourceExpr>, bool);

#[derive(Clone)]
pub(super) struct TarMemberList {
    pub index: u32,
    pub file: Word,
    pub recursive: bool,
    pub settings: TarListSettings,
}

#[derive(Clone, Copy)]
pub(super) struct TarListSettings {
    pub null: bool,
    pub verbatim: bool,
    pub unquote: bool,
}

impl Default for TarListSettings {
    fn default() -> Self {
        Self {
            null: false,
            verbatim: false,
            unquote: true,
        }
    }
}

#[derive(Default)]
pub(super) struct TarArguments {
    pub(super) mode: Option<TarMode>,
    pub(super) mode_source: Option<(u32, String)>,
    pub(super) to_stdout: bool,
    pub(super) archives: Vec<(u32, Word)>,
    pub(super) multi_volume: bool,
    pub(super) volume_label: bool,
    bsd_mode_checks: Vec<(u32, String, &'static [TarMode])>,
    pub(super) directory: Option<(u32, Word)>,
    pub(super) directories: Vec<(u32, Word, bool)>,
    pub(super) operands: Vec<TarMemberOperand>,
    pub(super) member_cwd: Option<ResourceExpr>,
    /// The [`effinterp_proto::unwalked_spelling`] of the folder members land
    /// in (the last `-C`, else the working directory), where the host left
    /// its `..` walk unanswered or the working directory is unknown.
    pub(super) member_cwd_unwalked: Option<String>,
    pub(super) member_lists: Vec<TarMemberList>,
    pub(super) list_settings: TarListSettings,
    pub(super) exclude_lists: Vec<(u32, Word)>,
    pub(super) excludes: Vec<Word>,
    pub(super) includes: Vec<Word>,
    pub(super) leading_excludes: Vec<Word>,
    pub(super) creation_excludes: Vec<(u32, ArchivePattern)>,
    pub(super) creation_exclude_lists: Vec<ArchivePattern>,
    pub(super) matching: Option<ArchivePattern>,
    pub(super) force_local: bool,
    pub(super) recursion: bool,
    pub(super) remove_files: bool,
    pub(super) renames_members: bool,
    pub(super) strip_components: u32,
    pub(super) substitutions: Vec<String>,
    pub(super) keep_old_files: bool,
    pub(super) preserve_permissions: bool,
    pub(super) interactive: bool,
    pub(super) may_unlink_existing: bool,
    /// A compression option (`-z`, `-j`, `-J`, `--zstd`, ...) or a
    /// compressor program (`-I`): reading the archive decompresses it.
    pub(super) decompresses: bool,
    pub(super) absolute_names: bool,
    pub(super) unknown: Vec<(u32, String)>,
    pub(super) rejected: Vec<(u32, String)>,
    pub(super) dialect: TarDialect,
    pub(super) command_options: TarCommandOptions,
    pub(super) files: TarOptionFiles,
    pub(super) binding_shape_known: bool,
    pub(super) matching_known: bool,
    pub(super) wildcards: bool,
    pub(super) selection_known: bool,
    pub(super) verify: bool,
    pub(super) limits: Vec<String>,
    pub(super) dereference: bool,
    pub(super) follow_operands: bool,
    pub(super) tar_options: Option<ResourceExpr>,
    pub(super) tar_options_empty: bool,
    pub(super) args: Vec<(u32, Word)>,
}

impl TarArguments {
    pub(super) fn add_operand(&mut self, index: u32, word: Word) {
        self.operands
            .push((index, word, self.member_cwd.clone(), self.recursion));
    }
}

/// GNU tar parses TAR_OPTIONS separately before argv. Its first actual argv
/// word is eligible for old-style parsing regardless of the environment.
pub(super) fn read_tar_arguments(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    dialect: TarDialect,
) -> Option<TarArguments> {
    let bsd = dialect == TarDialect::Bsd;
    let tar_options = if bsd {
        None
    } else {
        tar_environment_read(builder, ctx, model_node, "TAR_OPTIONS");
        ctx.environment_value("TAR_OPTIONS")
    };
    let prefixed = tar_options.as_ref().and_then(tar_option_words);
    let mut parsed = TarArguments {
        dialect,
        force_local: bsd,
        member_cwd: ctx.cwd_resource(),
        // With no -C, members land in the working directory, whose spelling
        // a later relative path from it shares where its path is unknown.
        member_cwd_unwalked: crate::models::common::unknown_cwd_spelling(builder, ctx, "."),
        recursion: true,
        matching_known: true,
        selection_known: true,
        binding_shape_known: true,
        tar_options_empty: tar_options.is_none() || prefixed.as_ref().is_some_and(Vec::is_empty),
        tar_options,
        ..Default::default()
    };
    if parsed.tar_options.is_some() && prefixed.is_none() {
        parsed.unknown.push((
            0,
            "TAR_OPTIONS is present or unresolved; effective tar options are unmodeled".into(),
        ));
    }
    let mut args: Vec<_> = prefixed
        .unwrap_or_default()
        .into_iter()
        .map(|word| (0, word))
        .collect();
    let argv_start = args.len();
    args.extend(
        ctx.argv
            .iter()
            .enumerate()
            .skip(1)
            .map(|(index, word)| (index as u32, word.clone())),
    );

    let mut end_of_options = false;
    let mut first_argv = true;
    let mut bsd_help = false;
    let mut rejected_words = Vec::new();
    let mut i = 0;
    while let Some((index, word)) = args.get(i).cloned() {
        let word_offset = i;
        let environment = i < argv_start;
        let limit = if environment { argv_start } else { args.len() };
        if i == argv_start {
            end_of_options = false;
        }
        let first = first_argv && !environment;
        first_argv &= environment;
        let text = word.literal_prefix();
        // bsdtar's option parser stops at its first operand. Its write
        // loop still handles -C as a directive, even after "--".
        if end_of_options {
            if bsd
                && parsed.mode.is_some_and(TarMode::writes_members)
                && let Some(suffix) = text.strip_prefix("-C")
            {
                let value = if suffix.is_empty() && word.as_literal().is_some() {
                    next_value(&args, &mut i, limit)
                } else {
                    Some((index, strip_literal_prefix(&word, 2)))
                };
                let detail = match &value {
                    None => Some("missing value for -C"),
                    Some((_, word)) if word.as_literal() == Some("") => Some("empty value for -C"),
                    _ => None,
                };
                if let Some(detail) = detail {
                    // The write loop has already opened the archive and
                    // processed the preceding operands.
                    tar_option_boundary(builder, ctx, model_node, index, detail);
                    break;
                }
                parsed.change_directory((builder, ctx, model_node), value.unwrap(), false);
            } else {
                parsed.add_operand(index, word);
            }
            i += 1;
            continue;
        }
        let mut role_known = word.as_literal().is_some();

        let mut forwarded_prefix = None;
        let long = if text == "--" && word.as_literal().is_some() {
            end_of_options = true;
            None
        } else if text.starts_with("--") {
            Some((index, word.clone()))
        } else if text.starts_with('-') && text.len() > 1
            || first && !text.starts_with('-') && word.as_literal().is_some()
        {
            let dashed = text.starts_with('-');
            let letters = text.strip_prefix('-').unwrap_or(text);
            if !dashed
                && !bsd
                && let Some(letter) = letters
                    .chars()
                    .filter(|&letter| {
                        short_option(letter, dialect)
                            .is_some_and(|option| option.arity == Arity::Required)
                    })
                    .nth(limit - i - 1)
            {
                // GNU explodes old-style clusters before argp handles even
                // an early help flag. Every required value must exist.
                tar_option_boundary(
                    builder,
                    ctx,
                    model_node,
                    index,
                    &format!("missing value for -{letter}"),
                );
                return None;
            }
            let mut accepted = String::new();
            let mut unrecognized = false;
            let mut long = None;
            for (offset, letter) in letters.char_indices() {
                let Some(option) = short_option(letter, dialect) else {
                    unrecognized = true;
                    continue;
                };
                accepted.push(letter);
                let name = format!("-{letter}");
                let suffix_start = offset + letter.len_utf8();
                if !option.bsd_modes.is_empty() {
                    parsed
                        .bsd_mode_checks
                        .push((index, name.clone(), option.bsd_modes));
                }
                let value = if option.arity == Arity::Required {
                    let value = if dashed
                        && (suffix_start < letters.len() || word.as_literal().is_none())
                    {
                        Some((index, strip_literal_prefix(&word, 1 + suffix_start)))
                    } else {
                        next_value(&args, &mut i, limit)
                    };
                    let Some(value) = value else {
                        tar_option_boundary(
                            builder,
                            ctx,
                            model_node,
                            index,
                            &format!("missing value for {name}"),
                        );
                        return None;
                    };
                    Some(value)
                } else {
                    None
                };
                match option.action {
                    Action::BsdLong if dashed => {
                        forwarded_prefix = Some(accepted[..accepted.len() - 1].to_string());
                        let (value_index, value) = value.unwrap();
                        long = Some((
                            value_index,
                            Word::new(
                                std::iter::once(WordPart::Literal("--".into()))
                                    .chain(value.parts)
                                    .collect(),
                            ),
                        ));
                    }
                    // Only the dashed -W path of bsdtar_getopt forwards to
                    // the long parser. Old-style W reaches bsdtar's error arm.
                    Action::BsdLong => {
                        tar_option_boundary(
                            builder,
                            ctx,
                            model_node,
                            index,
                            "-W requires dashed option syntax",
                        );
                        return None;
                    }
                    Action::Display if word.as_literal().is_none() => {}
                    Action::Display if environment => {}
                    action => {
                        bsd_help |= matches!(action, Action::BsdHelpOrLinks);
                        if !parsed.apply_option(
                            builder,
                            ctx,
                            model_node,
                            (index, &name, action),
                            value,
                        ) {
                            return None;
                        }
                    }
                }
                if dashed && option.arity == Arity::Required {
                    if !role_known && suffix_start == letters.len() {
                        parsed.limit(&name);
                    }
                    role_known = true;
                    accepted.push_str(&letters[suffix_start..]);
                    break;
                }
            }
            if unrecognized {
                if word.as_literal().is_some() {
                    parsed.rejected.push((index, text.to_string()));
                    if accepted.is_empty() {
                        rejected_words.push(word_offset);
                        first_argv |= first && dashed;
                    } else {
                        if dashed {
                            accepted.insert(0, '-');
                        }
                        args[word_offset].1 = Word::literal(accepted);
                    }
                } else {
                    parsed.binding_shape_known = false;
                    parsed.unknown.push((index, text.to_string()));
                }
            }
            long
        } else if bsd && text == "-" && word.as_literal().is_some() {
            // bsdtar_getopt treats a bare dash in option position as an
            // empty short cluster. An option value can still name stdin.
            rejected_words.push(word_offset);
            None
        } else {
            parsed.add_operand(index, word.clone());
            end_of_options = bsd;
            None
        };
        if let Some((long_index, long_word)) = long {
            let text = long_word.literal_prefix();
            let (name, attached) = text.split_once('=').map_or((text, None), |(name, _)| {
                (
                    name,
                    Some((long_index, strip_literal_prefix(&long_word, name.len() + 1))),
                )
            });
            role_known |= attached.is_some();
            let name_is_literal = attached.is_some() || long_word.as_literal().is_some();
            if let Some((spelling, option)) = long_option(name, dialect).filter(|_| name_is_literal)
            {
                if option.arity == Arity::Flag && attached.is_some() {
                    tar_option_boundary(
                        builder,
                        ctx,
                        model_node,
                        long_index,
                        &format!("{name} does not take a value"),
                    );
                    return None;
                }
                let value = match option.arity {
                    Arity::Required => {
                        let Some(value) = attached.or_else(|| next_value(&args, &mut i, limit))
                        else {
                            tar_option_boundary(
                                builder,
                                ctx,
                                model_node,
                                long_index,
                                &format!("missing value for {name}"),
                            );
                            return None;
                        };
                        Some(value)
                    }
                    Arity::Optional => attached,
                    Arity::Flag => None,
                };
                let default_display =
                    environment && matches!(spelling, "help" | "usage" | "version");
                let name = format!("--{spelling}");
                if !option.bsd_modes.is_empty() {
                    parsed
                        .bsd_mode_checks
                        .push((long_index, name.clone(), option.bsd_modes));
                }
                if !default_display
                    && !parsed.apply_option(
                        builder,
                        ctx,
                        model_node,
                        (long_index, &name, option.action),
                        value,
                    )
                {
                    return None;
                }
            } else if name_is_literal {
                parsed.rejected.push((long_index, text.to_string()));
                if let Some(prefix) = forwarded_prefix {
                    if prefix.is_empty() {
                        rejected_words.push(word_offset);
                        first_argv |= first;
                    } else {
                        args[word_offset].1 = Word::literal(format!("-{prefix}"));
                    }
                    if i != word_offset {
                        rejected_words.push(i);
                    }
                } else if word.literal_prefix().starts_with("--") {
                    rejected_words.push(word_offset);
                    first_argv |= first;
                }
            } else {
                parsed.binding_shape_known = false;
                parsed.unknown.push((long_index, text.to_string()));
            }
        }
        if !role_known {
            let argument = arg_node(builder, ctx, index);
            builder.boundary(Boundary {
                reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: crate::builder::KNOWN_DOMAINS
                    .iter()
                    .map(|d| Domain::new(*d))
                    .collect(),
                provenance: vec![argument, model_node],
                limit: None,
                detail: Some(
                    "symbolic tar operand may select options or executable callbacks".into(),
                ),
            });
        }
        i += 1;
    }
    if bsd_help && parsed.mode.is_none() {
        return None;
    }
    if let Some(mode) = parsed.mode
        && let Some((index, name, _)) = parsed
            .bsd_mode_checks
            .iter()
            .find(|(_, _, modes)| !modes.contains(&mode))
    {
        tar_option_boundary(
            builder,
            ctx,
            model_node,
            *index,
            &format!("{name} is not permitted with {}", mode.name()),
        );
        return None;
    }
    if let [_, (index, _), ..] = parsed.archives.as_slice()
        && !parsed.multi_volume
        && !matches!(parsed.tar_options, Some(ResourceExpr::Union { .. }))
    {
        tar_option_boundary(
            builder,
            ctx,
            model_node,
            *index,
            "multiple --file/-f archives require --multi-volume/-M",
        );
        return None;
    }
    let mut rejected_words = rejected_words.into_iter().peekable();
    parsed.args = args
        .into_iter()
        .enumerate()
        .filter_map(|(index, arg)| rejected_words.next_if_eq(&index).is_none().then_some(arg))
        .collect();
    Some(parsed)
}

fn next_value(args: &[(u32, Word)], i: &mut usize, limit: usize) -> Option<(u32, Word)> {
    if *i + 1 < limit {
        *i += 1;
        return Some(args[*i].clone());
    }
    None
}
