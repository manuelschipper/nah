use std::borrow::Cow;

use effinterp_proto::{PathKind, ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::find::find_observe;
use crate::paths::resolve_fs_word_with_cwd;
use crate::word::Word;

use super::super::{ArchiveList, ArchivePattern, archive_list};
use super::TarDialect;
use super::arguments::{TarArguments, TarListSettings, TarMemberList, TarMemberOperand};

pub(super) enum TarCreationInput {
    Member(TarMemberOperand),
    MemberList(u32, Word),
    ExcludeList(u32, Word, ArchivePattern),
    UnknownMember(u32),
    BeginPossibleMembers(effinterp_proto::Condition),
    EndPossibleMembers,
}

/// Tar reads the control file in its original directory. GNU tar's -C is a
/// virtual chdir for subsequent members, and bsdtar opens the list before
/// applying its deferred -C. The member names resolve at the -C in force.
pub(super) fn recover_members(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    arguments: &TarArguments,
    model_node: ProvenanceRef,
) -> Vec<TarCreationInput> {
    let bsd = arguments.dialect == TarDialect::Bsd;
    if arguments.member_lists.is_empty() && (bsd || arguments.exclude_lists.is_empty()) {
        return arguments
            .operands
            .iter()
            .cloned()
            .map(TarCreationInput::Member)
            .collect();
    }
    let mut recovered = Vec::new();
    let mut cwd = ctx.cwd_resource();
    let mut stdin_unavailable = !bsd
        && arguments
            .exclude_lists
            .iter()
            .any(|(_, file)| file.as_literal() == Some("-"));
    enum Input<'a> {
        Directory(&'a Word),
        List(&'a TarMemberList),
        Exclusions(&'a Word, &'a ArchivePattern),
        Member(&'a TarMemberOperand),
    }
    let mut inputs: Vec<_> = arguments
        .directories
        .iter()
        .map(|(index, directory, option)| {
            (
                (if bsd && *option { 0 } else { 2 }, *index),
                Input::Directory(directory),
            )
        })
        .chain(
            arguments
                .member_lists
                .iter()
                .map(|list| ((if bsd { 1 } else { 2 }, list.index), Input::List(list))),
        )
        .chain(
            arguments
                .exclude_lists
                .iter()
                .zip(&arguments.creation_exclude_lists)
                .filter(|_| !bsd)
                .map(|((index, file), pattern)| ((2, *index), Input::Exclusions(file, pattern))),
        )
        .chain(
            arguments
                .operands
                .iter()
                .map(|member| ((2, member.0), Input::Member(member))),
        )
        .collect();
    inputs.sort_by_key(|(position, _)| *position);
    for ((_, index), input) in inputs {
        let list = match input {
            Input::Directory(directory) => {
                cwd = Some(resolve_fs_word_with_cwd(directory, cwd.take()));
                continue;
            }
            Input::Member((index, member, _, recursive)) => {
                recovered.push(TarCreationInput::Member((
                    *index,
                    member.clone(),
                    cwd.clone(),
                    *recursive,
                )));
                continue;
            }
            Input::Exclusions(file, pattern) => {
                recovered.push(TarCreationInput::ExcludeList(
                    index,
                    file.clone(),
                    pattern.clone(),
                ));
                continue;
            }
            Input::List(list) => list,
        };
        let settings = if bsd {
            arguments.list_settings
        } else {
            list.settings
        };
        let recursive = if bsd {
            arguments.recursion
        } else {
            list.recursive
        };
        let mut condition = None;
        let text = if list.file.as_literal() == Some("-") {
            if std::mem::replace(&mut stdin_unavailable, true) {
                recovered.push(TarCreationInput::UnknownMember(list.index));
                continue;
            }
            ctx.stdin_source(builder)
                .or_else(|| {
                    let text = printed_member_list(ctx, settings, bsd)?;
                    condition = ctx.stdin?.paths.as_ref()?.condition.clone();
                    Some(text)
                })
                .map_or(ArchiveList::Unknown, ArchiveList::Known)
        } else {
            recovered.push(TarCreationInput::MemberList(list.index, list.file.clone()));
            archive_list(builder, ctx, &list.file)
        };
        let text = match text {
            ArchiveList::Known(text) => text,
            // A source resolver can report a miss for a path outside its
            // inventory. Require an observed absent path before ruling out
            // member reads from this list.
            ArchiveList::Missing
                if matches!(ctx.resolve_fs_word(&list.file),
                    ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } }
                    if find_observe(builder, &path, model_node).is_some_and(|fact| fact.kind == PathKind::Missing)
                ) =>
            {
                break;
            }
            ArchiveList::Missing | ArchiveList::Unknown => {
                recovered.push(TarCreationInput::UnknownMember(list.index));
                continue;
            }
        };
        let possible_members = condition.is_some();
        if let Some(condition) = condition {
            recovered.push(TarCreationInput::UnknownMember(list.index));
            recovered.push(TarCreationInput::BeginPossibleMembers(condition));
        }
        let mut remaining = text.as_str();
        let mut separator = if settings.null { '\0' } else { '\n' };
        while let Some(name) = next_name(&mut remaining, &mut separator, !bsd) {
            if !crate::nest::charge_analysis_steps(builder, ctx.nest.budget, 1, None) {
                recovered.push(TarCreationInput::UnknownMember(list.index));
                break;
            }
            let name = if !bsd && !settings.verbatim {
                name.trim_matches(|character: char| character.is_ascii_whitespace())
            } else if bsd && !settings.null {
                name.strip_suffix('\r').unwrap_or(name)
            } else {
                name
            };
            if name.is_empty() {
                continue;
            }
            if name.contains('\0') {
                recovered.push(TarCreationInput::UnknownMember(list.index));
                break;
            }
            if bsd && !settings.null && name == "-C" {
                let Some(directory) = next_name(&mut remaining, &mut separator, false)
                    .filter(|directory| !directory.is_empty())
                else {
                    recovered.push(TarCreationInput::UnknownMember(list.index));
                    break;
                };
                change_directory(&mut cwd, directory.strip_suffix('\r').unwrap_or(directory));
                continue;
            }
            let decoded;
            let name = if !bsd && !settings.verbatim && settings.unquote {
                decoded = unquote_name(name);
                let Ok(name) = std::str::from_utf8(&decoded) else {
                    recovered.push(TarCreationInput::UnknownMember(list.index));
                    if decoded.starts_with(b"-") {
                        break;
                    }
                    continue;
                };
                name
            } else {
                name
            };
            if name.is_empty() {
                continue;
            }
            if !bsd && !settings.verbatim {
                // GNU evaluates option lines after unquoting. A list that can
                // change the parser in ways not read here is open-ended.
                if name.starts_with('-') {
                    let directory = name
                        .strip_prefix("--directory=")
                        .or_else(|| name.strip_prefix("-C").map(str::trim_start))
                        .filter(|directory| {
                            !directory.is_empty()
                                && !directory.contains([' ', '\t', '\'', '"', '$', '`'])
                        });
                    let Some(directory) = directory else {
                        recovered.push(TarCreationInput::UnknownMember(list.index));
                        break;
                    };
                    change_directory(&mut cwd, directory);
                    continue;
                }
            }
            recovered.push(TarCreationInput::Member((
                list.index,
                Word::literal(name),
                cwd.clone(),
                recursive,
            )));
        }
        if possible_members {
            recovered.push(TarCreationInput::EndPossibleMembers);
        }
    }
    recovered
}

fn printed_member_list(
    ctx: &InvocationCtx<'_>,
    settings: TarListSettings,
    bsd: bool,
) -> Option<String> {
    let paths = ctx.stdin?.paths.as_ref()?;
    let nul = match paths.delimiter {
        crate::models::PrintedPathDelimiter::Nul => true,
        crate::models::PrintedPathDelimiter::Newline => false,
        crate::models::PrintedPathDelimiter::Whitespace => return None,
    };
    if paths.under.is_some() || settings.null != nul && (bsd || settings.null) {
        return None;
    }
    let mut text = String::new();
    for path in &paths.paths {
        let path = path.as_literal()?;
        // A listing gives the names but not their order. Option records and
        // embedded separators can change how later names are parsed.
        if !(settings.null && settings.verbatim)
            && (path.trim_start().starts_with('-') || path.contains(['\\', '\n']))
        {
            return None;
        }
        text.push_str(path);
        text.push(if nul { '\0' } else { '\n' });
    }
    Some(text)
}

fn unquote_name(name: &str) -> Cow<'_, [u8]> {
    if !name.contains('\\') {
        return Cow::Borrowed(name.as_bytes());
    }
    let mut decoded = Vec::with_capacity(name.len());
    let mut bytes = name.bytes().peekable();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        let Some(escaped) = bytes.next() else {
            decoded.push(byte);
            break;
        };
        let unquoted = match escaped {
            b'\\' => b'\\',
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            b'?' => 127,
            b'0'..=b'7' => {
                let mut value = escaped - b'0';
                for _ in 0..2 {
                    let Some(b'0'..=b'7') = bytes.peek() else {
                        break;
                    };
                    value = (value << 3) | (bytes.next().expect("peeked digit") - b'0');
                }
                if value == 0 {
                    break;
                }
                value
            }
            _ => {
                decoded.push(byte);
                escaped
            }
        };
        decoded.push(unquoted);
    }
    Cow::Owned(decoded)
}

fn change_directory(cwd: &mut Option<ResourceExpr>, directory: &str) {
    *cwd = Some(resolve_fs_word_with_cwd(
        &Word::literal(directory),
        cwd.take(),
    ));
}

fn next_name<'a>(
    remaining: &mut &'a str,
    separator: &mut char,
    detect_nul: bool,
) -> Option<&'a str> {
    if remaining.is_empty() {
        return None;
    }
    // GNU switches this list to NUL termination when it encounters a NUL
    // before the next newline. Its option-handling mode stays as selected.
    let split = if detect_nul && *separator == '\n' {
        remaining.find(['\n', '\0'])
    } else {
        remaining.find(*separator)
    };
    let Some(at) = split else {
        return Some(std::mem::take(remaining));
    };
    let (name, rest) = remaining.split_at(at);
    if rest.starts_with('\0') {
        *separator = '\0';
    }
    *remaining = &rest[1..];
    Some(name)
}
