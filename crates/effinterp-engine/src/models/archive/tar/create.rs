use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{
    arg_effect, fs_arg_effect, program_input_attrs, trailing_slash_follows_link,
};
use crate::models::find::find_observe;
use crate::paths::resolve_fs_word_with_cwd;
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::super::member_exclusions::tar_member_excluded;
use super::super::{ArchivePattern, ArchiveReadSelection, ArchiveSelectionDialect, archive_list};
use super::archive_endpoint::{TarArchiveEndpoint, emit_tar_archive_write};
use super::arguments::TarArguments;
use super::creation_lists::{TarCreationInput, recover_members};
use super::option_effects::read_file;
use super::{TarDialect, TarOptionEvidence};

/// Archive creation encodes member reads, and `--remove-files` deletes the member
/// itself without following its final link.
pub(super) fn emit_tar_creation(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    arguments: &TarArguments,
    endpoint: &TarArchiveEndpoint,
    options: &TarOptionEvidence,
) -> (Vec<u32>, Option<u32>, bool, bool) {
    let TarArguments {
        ref leading_excludes,
        recursion,
        remove_files,
        dereference,
        follow_operands,
        ..
    } = *arguments;
    let mut source_effects = Vec::new();
    let mut narrowed_effect = false;
    let mut unresolved = false;
    let bsd = arguments.dialect == TarDialect::Bsd;

    // A member glob cannot spell a dereference flag, so it leaves how
    // tar stores links known.
    let link_handling_understood = arguments.unknown.is_empty()
        && arguments
            .args
            .iter()
            .all(|(_, word)| word.as_literal().is_some() || member_glob(word));
    let archive_effect = emit_tar_archive_write(builder, ctx, model_node, endpoint);
    let inputs = recover_members(builder, ctx, arguments, model_node);
    let filters_known =
        options.understood && !matches!(arguments.tar_options, Some(ResourceExpr::Union { .. }));
    let mut exclusions = arguments.creation_excludes.clone();
    let exclusion_stdin_is_unambiguous = arguments
        .exclude_lists
        .iter()
        .filter(|(_, file)| file.as_literal() == Some("-"))
        .count()
        == 1
        && !arguments
            .member_lists
            .iter()
            .any(|list| list.file.as_literal() == Some("-"));
    // BSD loads its exclusion lists before it visits any member. GNU
    // loads each list when it reaches that option while visiting members.
    if bsd && filters_known {
        for ((index, file), matching) in arguments
            .exclude_lists
            .iter()
            .zip(&arguments.creation_exclude_lists)
        {
            if let Some(text) = archive_list(builder, ctx, file).text() {
                add_exclusion_list(&mut exclusions, *index, matching, &text, true);
            }
        }
    }
    let inclusions: Vec<_> = arguments
        .includes
        .iter()
        .filter_map(Word::as_literal)
        .map(str::to_owned)
        .collect();
    for input in &inputs {
        let (index, operand, cwd, recursive) = match input {
            TarCreationInput::Member(member) => member,
            TarCreationInput::BeginPossibleMembers(condition) => {
                builder.push_bound_condition(condition.clone());
                continue;
            }
            TarCreationInput::EndPossibleMembers => {
                builder.pop_condition();
                continue;
            }
            TarCreationInput::MemberList(index, file) => {
                read_file(builder, ctx, model_node, *index, file, false);
                continue;
            }
            TarCreationInput::ExcludeList(index, file, matching) => {
                let from_stdin = file.as_literal() == Some("-");
                if !from_stdin {
                    read_file(builder, ctx, model_node, *index, file, false);
                }
                if filters_known {
                    let text = if from_stdin {
                        exclusion_stdin_is_unambiguous
                            .then(|| ctx.stdin_source(builder))
                            .flatten()
                    } else {
                        archive_list(builder, ctx, file).text()
                    };
                    if let Some(text) = text {
                        add_exclusion_list(&mut exclusions, *index, matching, &text, false);
                    }
                }
                continue;
            }
            TarCreationInput::UnknownMember(index) => {
                // An unknown list contributes an unspecified input with no tree root.
                unresolved = true;
                let mut attributes = program_input_attrs();
                attributes.insert(
                    "archive_member_list_unknown".into(),
                    effinterp_proto::AttrValue::Bool(true),
                );
                if let Some(effect) = arg_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    "filesystem.read",
                    unresolved_resource("filesystem"),
                    attributes,
                ) {
                    source_effects.push(effect);
                }
                if remove_files {
                    arg_effect(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        "filesystem.delete",
                        unresolved_resource("filesystem"),
                        removal_attrs(recursion),
                    );
                }
                continue;
            }
        };
        let resource = resolve_fs_word_with_cwd(operand, cwd.clone());
        let name = operand.as_literal().or(match &resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Some(path.as_str()),
            _ => None,
        });
        // The member itself goes, a link as the link: removal
        // never follows it. An excluded member is never added, so
        // never removed.
        if remove_files
            && !(options.exclusion_proofs
                && tar_member_excluded(leading_excludes, name) == Some(true))
        {
            narrowed_effect = true;
            fs_arg_effect(
                builder,
                ctx,
                model_node,
                *index,
                operand,
                "filesystem.delete",
                resource.clone(),
                removal_attrs(*recursive),
            );
        }
        let selection = operand
            .as_literal()
            .filter(|text| filters_known && !(bsd && text.starts_with('@')))
            .and_then(|name| {
                ArchiveReadSelection::new(
                    if bsd {
                        ArchiveSelectionDialect::BsdTar
                    } else {
                        ArchiveSelectionDialect::GnuTar
                    },
                    name,
                    exclusions
                        .iter()
                        .filter(|(after, _)| bsd || after < index)
                        .map(|(_, pattern)| pattern.clone())
                        .collect(),
                    inclusions.clone(),
                )
            });
        if selection
            .as_ref()
            .is_some_and(|selection| selection.skips(""))
            && (!bsd
                || !recursive
                || matches!(&resource, ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } if find_observe(builder, path, model_node)
                    .is_some_and(|fact| fact.kind == effinterp_proto::PathKind::File)))
        {
            continue;
        }
        // A link archived as the link stores only the name it
        // points at; tar reads nothing through it. A trailing
        // slash makes the lookup follow it.
        if options.understood
            && !dereference
            && !follow_operands
            && operand
                .as_literal()
                .is_some_and(|text| !text.ends_with('/'))
            && let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } = &resource
            && find_observe(builder, path, model_node)
                .is_some_and(|fact| fact.kind == effinterp_proto::PathKind::Symlink)
        {
            continue;
        }
        if let Some(effect) = fs_arg_effect(
            builder,
            ctx,
            model_node,
            *index,
            operand,
            "filesystem.read",
            resource,
            {
                let mut attributes = program_input_attrs();
                attributes.insert(
                    "recursive".into(),
                    effinterp_proto::AttrValue::Bool(*recursive),
                );
                if let Some(selection) = &selection {
                    selection.add_to(&mut attributes);
                }
                // The traversal reads what the links below the
                // member name, so the listing follows them too.
                // Without a dereference flag tar stores each link
                // as the link. bsdtar -H follows only the member's
                // own link, and an unread option might follow
                // them, so neither is stated.
                if dereference {
                    attributes.insert(
                        "follow_links".into(),
                        effinterp_proto::AttrValue::Bool(true),
                    );
                } else if link_handling_understood && !follow_operands {
                    attributes.insert(
                        "follow_links".into(),
                        effinterp_proto::AttrValue::Bool(false),
                    );
                    if operand
                        .as_literal()
                        .is_some_and(trailing_slash_follows_link)
                    {
                        attributes.insert(
                            "follow_final_link".into(),
                            effinterp_proto::AttrValue::Bool(true),
                        );
                    }
                }
                attributes
            },
        ) {
            source_effects.push(effect);
        }
    }
    (source_effects, archive_effect, narrowed_effect, unresolved)
}

fn add_exclusion_list(
    exclusions: &mut Vec<(u32, ArchivePattern)>,
    index: u32,
    matching: &ArchivePattern,
    text: &str,
    bsd: bool,
) {
    exclusions.extend(
        text.split_terminator('\n')
            .filter(|line| !line.is_empty() && !line.contains('\0'))
            .map(|line| {
                let mut pattern = matching.clone();
                pattern.text = if bsd {
                    line.strip_suffix('\r').unwrap_or(line)
                } else {
                    line
                }
                .to_owned();
                (index, pattern)
            }),
    );
}

fn removal_attrs(recursive: bool) -> crate::models::common::Attrs {
    std::collections::BTreeMap::from([(
        "recursive".into(),
        effinterp_proto::AttrValue::Bool(recursive),
    )])
}
/// A glob whose every expansion begins with the same literal non-dash
/// character, so it names members and never an option.
fn member_glob(word: &Word) -> bool {
    word.parts
        .iter()
        .all(|part| matches!(part, WordPart::Literal(_) | WordPart::Glob(_)))
        && match word.parts.first() {
            Some(WordPart::Literal(text)) => !text.is_empty() && !text.starts_with('-'),
            Some(WordPart::Glob(text)) => text.chars().next().is_some_and(|first| {
                first.is_ascii_alphanumeric() || matches!(first, '.' | '/' | '_')
            }),
            _ => false,
        }
}
