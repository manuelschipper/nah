use effinterp_proto::{AttrValue, CausalAssurance, Port, ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::flow::{BindEnd, FlowStage, PortBinding};
use crate::models::InvocationCtx;
use crate::models::common::{
    ARCHIVE_MEMBER_INCLUDES, ARCHIVE_MEMBER_MATCH, ARCHIVE_PATH_MODE, archive_member_output_attrs,
    arg_effect, fs_arg_effect,
};
use crate::models::stream_decode::{stream_transform, unpacked_from_files_attr};
use crate::paths::{filesystem_glob, resolve_fs_word_with_cwd};
use crate::word::Word;

use super::super::extraction::{extraction_scope, note_extracted_entries};
use super::super::member_exclusions::tar_member_excluded;
use super::archive_endpoint::{TarArchiveEndpoint, emit_tar_archive_read};
use super::arguments::{TarArguments, TarMemberOperand};
use super::{ExtractionScope, TarOptionEvidence};

/// Tar extraction keeps a directory-wide write when named members cannot bound its writes.
pub(super) fn emit_tar_extraction(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    arguments: &mut TarArguments,
    endpoint: &TarArchiveEndpoint,
    options: &TarOptionEvidence,
    scope: ExtractionScope,
) -> (Option<u32>, bool) {
    // libarchive refuses an empty --include before opening the archive.
    if options.known
        && arguments
            .includes
            .iter()
            .any(|pattern| pattern.as_literal() == Some(""))
    {
        return (None, false);
    }
    let archive_effect = emit_tar_archive_read(builder, ctx, model_node, endpoint);
    // Whether tar's own decompression reads a file on disk, asked before its
    // member writes join the plan: they are not earlier steps of the call.
    let decompressed_from = arguments
        .decompresses
        .then(|| {
            let input = match (archive_effect, &endpoint.archive) {
                (Some(_), Some((_, word))) => word.clone(),
                _ => Word::literal("-"),
            };
            unpacked_from_files_attr(builder, ctx, [&input])
        })
        .flatten();
    // Libarchive marks an inclusion as found, then checks exclusions before
    // extracting it. A literal exclusion of the same name covers its subtree
    // too. Keep patterns and renamed selections in the broader model.
    if arguments.dialect == super::TarDialect::Bsd
        && options.known
        && !arguments.renames_members
        && arguments.substitutions.is_empty()
        && !arguments.excludes.is_empty()
        && !arguments.operands.is_empty()
        && arguments.member_lists.is_empty()
    {
        arguments.operands.retain(|(_, member, _, _)| {
            !literal_tar_member(member).is_some_and(|name| {
                arguments
                    .excludes
                    .iter()
                    .any(|pattern| pattern.as_literal() == Some(name))
            })
        });
        if arguments.operands.is_empty() && arguments.includes.is_empty() {
            return (archive_effect, false);
        }
    }
    let TarArguments {
        ref directory,
        ref operands,
        ref member_lists,
        ref exclude_lists,
        ref excludes,
        ref member_cwd,
        ref mut substitutions,
        ref tar_options,
        ref unknown,
        to_stdout,
        renames_members,
        absolute_names,
        strip_components,
        dialect,
        preserve_permissions,
        interactive,
        keep_old_files,
        binding_shape_known,
        tar_options_empty,
        may_unlink_existing,
        decompresses,
        ..
    } = *arguments;
    let TarArchiveEndpoint {
        ref archive,
        ref remote_host,
        stdio_archive,
        unsupported_archive,
    } = *endpoint;
    let bsd_substitution = dialect == super::TarDialect::Bsd;
    let mut narrowed_effect = false;
    let (target_index, target_word) = directory.clone().unwrap_or_else(|| (0, Word::literal(".")));
    // An empty -C fails before extracting to that directory.
    // GNU tar can also extract named members to earlier directories.
    let target_word = if options.known && operands.is_empty() && member_lists.is_empty() {
        target_word.nonempty()
    } else {
        Some(std::borrow::Cow::Borrowed(&target_word))
    };
    if !to_stdout
        && arguments.command_options.to_command.is_none()
        && let Some(target_word) = target_word
    {
        let target_word = target_word.as_ref();
        let target_directory = member_cwd
            .clone()
            .unwrap_or_else(|| resolve_fs_word_with_cwd(target_word, ctx.cwd_resource()));
        let target = match scope {
            ExtractionScope::Children => {
                filesystem_glob("*", Some(target_directory.clone()), ctx.nest.path_platform)
            }
            ExtractionScope::Descendants => extraction_scope(target_directory.clone()),
        };
        // Named members bound what is extracted whatever the
        // archive holds, even one read from stdin or a tape.
        let states_members = options.known && !renames_members && substitutions.is_empty();
        // Every member is named and gets a write of its own, so
        // the directory-wide write holds no other entry.
        let excluding = if options.exclusion_proofs {
            &excludes[..]
        } else {
            &[]
        };
        let every_member_stated = states_members
            && !absolute_names
            && member_lists.is_empty()
            && arguments.includes.is_empty()
            && !operands.is_empty()
            && operands.iter().all(|(_, member, _, _)| {
                stated_member_landings(
                    member,
                    absolute_names,
                    excluding,
                    strip_components,
                    bsd_substitution,
                )
                .is_some()
            });
        // Otherwise the members of a local archive bound what is
        // extracted, each at the name it carries after the stated
        // renames: all of them with no member named, and some of
        // them when members are named.
        let local_archive = archive
            .as_ref()
            .filter(|_| {
                unknown.is_empty()
                    && arguments.selection_known
                    && !arguments.multi_volume
                    && !renames_members
                    && remote_host.is_none()
                    && !stdio_archive
                    && !unsupported_archive
            })
            .and_then(|(_, word)| {
                crate::models::common::concrete_fs_path(&resolve_fs_word_with_cwd(
                    word,
                    ctx.cwd_resource(),
                ))
            });
        let mut writes = Vec::new();
        let mut attributes = archive_member_output_attrs();
        if member_cwd.as_ref() == Some(&target_directory)
            && let Some(unwalked) = &arguments.member_cwd_unwalked
        {
            attributes.insert(
                effinterp_proto::UNWALKED_SPELLING.into(),
                AttrValue::String(unwalked.clone()),
            );
        }
        attributes.insert("recursive".into(), effinterp_proto::AttrValue::Bool(true));
        attributes.insert(
            "archive_extraction".into(),
            effinterp_proto::AttrValue::Bool(true),
        );
        if absolute_names {
            attributes.insert(
                ARCHIVE_PATH_MODE.into(),
                AttrValue::String("absolute".into()),
            );
        }
        if options.implementation_unestablished {
            attributes.insert(
                "tar_dialect".into(),
                AttrValue::String(if bsd_substitution { "bsd" } else { "gnu" }.into()),
            );
        }
        if every_member_stated {
            attributes.insert(
                crate::models::common::MEMBERS_STATED.into(),
                effinterp_proto::AttrValue::Bool(true),
            );
        }
        if let Some(path) = local_archive.as_ref().filter(|_| !every_member_stated) {
            attributes.insert(
                if operands.is_empty() && member_lists.is_empty() && arguments.includes.is_empty() {
                    crate::models::common::EXTRACTS_ARCHIVE
                } else {
                    crate::models::common::EXTRACTS_FROM_ARCHIVE
                }
                .into(),
                effinterp_proto::AttrValue::String(path.clone()),
            );
            // GNU tar and bsdtar both drop a member whose stored
            // name a literal `--exclude` pattern spells. Where a
            // strip or rename also runs, which name a pattern is
            // matched against differs by tar, so none is read.
            let excluded = excludes
                .iter()
                .filter_map(Word::as_literal)
                .filter(|pattern| {
                    !pattern.is_empty() && !pattern.contains(['*', '?', '[', '\\', '^', '$'])
                })
                .map(|pattern| effinterp_proto::AttrValue::String(pattern.into()))
                .collect::<Vec<_>>();
            if strip_components == 0 && substitutions.is_empty() && !excluded.is_empty() {
                attributes.insert(
                    crate::models::common::EXCLUDED_MEMBERS.into(),
                    effinterp_proto::AttrValue::List(excluded),
                );
            }
            if member_lists.is_empty()
                && operands.iter().all(|(_, _, cwd, _)| cwd == member_cwd)
                && let Some(includes) = arguments
                    .includes
                    .iter()
                    .chain(operands.iter().map(|(_, word, _, _)| word))
                    .map(|word| word.as_literal().map(|text| AttrValue::String(text.into())))
                    .collect::<Option<Vec<_>>>()
                && !includes.is_empty()
            {
                let matching = if bsd_substitution {
                    if arguments.recursion {
                        "recursive_path_glob"
                    } else {
                        "tar_path_glob"
                    }
                } else if arguments.wildcards {
                    "recursive_component_glob"
                } else {
                    "recursive_literal"
                };
                attributes.insert(
                    ARCHIVE_MEMBER_MATCH.into(),
                    AttrValue::String(matching.into()),
                );
                attributes.insert(ARCHIVE_MEMBER_INCLUDES.into(), AttrValue::List(includes));
            }
        }
        let keeps_existing_files = keep_old_files
            && !may_unlink_existing
            && unknown.is_empty()
            && ctx.argv.iter().all(|word| word.as_literal().is_some());
        let includes = !arguments.includes.is_empty();
        let literal_selection = || {
            operands
                .iter()
                .map(|(_, word, cwd, recursive)| {
                    (cwd == member_cwd).then_some(())?;
                    Some((literal_tar_member(word)?, *recursive))
                })
                .collect::<Option<Vec<_>>>()
        };
        if preserve_permissions
            && options.understood
            && !interactive
            && (!keep_old_files || keeps_existing_files)
            && binding_shape_known
            && member_lists.is_empty()
            && exclude_lists.is_empty()
            && (tar_options_empty
                || !bsd_substitution && matches!(tar_options, Some(ResourceExpr::Literal { .. })))
            && member_cwd.is_some()
            && let Some(archive) = &local_archive
            && let Some(selected) = if includes {
                attributes
                    .contains_key(ARCHIVE_MEMBER_INCLUDES)
                    .then_some(None)
            } else {
                literal_selection().map(Some)
            }
            && let Some(excluded) = excludes
                .iter()
                .map(|word| literal_tar_member(word).map(|name| AttrValue::String(name.into())))
                .collect::<Option<Vec<_>>>()
        {
            attributes.insert(
                "tar_permissions_archive".into(),
                AttrValue::String(archive.clone()),
            );
            if let Some(selected) = selected {
                attributes.insert(
                    "tar_selected_members".into(),
                    AttrValue::List(
                        selected
                            .iter()
                            .map(|(name, _)| AttrValue::String((*name).into()))
                            .collect(),
                    ),
                );
                attributes.insert(
                    "tar_recursive_members".into(),
                    AttrValue::List(
                        selected
                            .into_iter()
                            .filter(|(_, recursive)| *recursive)
                            .map(|(name, _)| AttrValue::String(name.into()))
                            .collect(),
                    ),
                );
            }
            attributes.insert("tar_excluded_members".into(), AttrValue::List(excluded));
        }
        if attributes.contains_key("tar_permissions_archive")
            || local_archive.is_some() && !every_member_stated
        {
            if strip_components > 0 {
                attributes.insert(
                    crate::models::common::STRIP_COMPONENTS.into(),
                    AttrValue::Int(strip_components.into()),
                );
            }
            if !substitutions.is_empty() {
                attributes.insert(
                    crate::models::common::MEMBER_SUBSTITUTIONS.into(),
                    AttrValue::List(
                        std::mem::take(substitutions)
                            .into_iter()
                            .map(AttrValue::String)
                            .collect(),
                    ),
                );
            }
        }
        if keeps_existing_files {
            attributes.insert(
                "keeps_existing_files".into(),
                effinterp_proto::AttrValue::Bool(true),
            );
        }
        // Tar does not make its destination; with every member stated their
        // writes say what lands, and otherwise anything beneath it may.
        if !every_member_stated {
            note_extracted_entries(builder, &target_directory, None, false);
        }
        if ctx.tracks_host_context_environment() {
            writes.extend(fs_arg_effect(
                builder,
                ctx,
                model_node,
                target_index,
                target_word,
                "filesystem.write",
                target,
                attributes,
            ));
        } else {
            writes.extend(arg_effect(
                builder,
                ctx,
                model_node,
                0,
                "filesystem.write",
                target,
                attributes,
            ));
        }
        if states_members {
            let members = named_member_writes(
                builder,
                ctx,
                model_node,
                operands,
                absolute_names,
                excluding,
                strip_components,
                bsd_substitution,
            );
            narrowed_effect |= !members.is_empty();
            writes.extend(members);
        }
        // The extracted files are decoded from the archive's
        // bytes: a named local or remote archive, or standard
        // input for `-f -`. Without `-f` the archive is TAPE or a
        // compiled default, which common builds set to standard input,
        // so it may be; that choice keeps its boundary.
        let archive_end = match (archive_effect, archive) {
            (Some(read), _) => Some(BindEnd::Effect(read)),
            (None, None) => Some(BindEnd::Port(Port::Stdin)),
            (None, Some(_)) => stdio_archive.then_some(BindEnd::Port(Port::Stdin)),
        };
        if let Some(from) = archive_end.filter(|_| !writes.is_empty()) {
            // Tar's own decompression decodes the archive as a decompressor
            // piped into it would, and says so for a file on disk the same
            // way, so `printf ... | tar -xz` is judged as `| gunzip | tar -x`.
            let decode = decompresses
                .then(|| {
                    let mut attributes = vec![("transform", "decode")];
                    attributes.extend(decompressed_from);
                    stream_transform(builder, ctx, model_node, &attributes)
                })
                .flatten();
            let binding = |from: BindEnd, to: BindEnd| PortBinding {
                assurance: CausalAssurance::Conservative,
                from,
                to,
            };
            let mut bindings = writes
                .iter()
                .map(|write| binding(from.clone(), BindEnd::Effect(*write)))
                .collect::<Vec<_>>();
            if let Some(decode) = decode {
                bindings.push(binding(from.clone(), BindEnd::Effect(decode)));
                bindings.extend(
                    writes
                        .iter()
                        .map(|write| binding(BindEnd::Effect(decode), BindEnd::Effect(*write))),
                );
            }
            builder.flow_stage(FlowStage {
                execution: Some(builder.current_execution()),
                effects: archive_effect
                    .into_iter()
                    .chain(decode)
                    .chain(writes.iter().copied())
                    .collect(),
                bindings,
                provenance: vec![model_node],
            });
        }
    }
    (archive_effect, narrowed_effect)
}

/// Extracting named members writes exactly those names under the extraction
/// directory, or their whole subtree when a member is a directory; tar fails on
/// a name the archive lacks. Tar strips a leading `/` unless `-P` keeps it. A
/// member that may be a pattern (bsdtar, GNU `--wildcards`) or climbs with
/// `..` keeps only the directory-wide write, as does a member an `--exclude`
/// pattern drops. Returns the member writes stated.
#[allow(clippy::too_many_arguments)]
fn named_member_writes(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    operands: &[TarMemberOperand],
    absolute_names: bool,
    excludes: &[Word],
    strip_components: u32,
    bsd_patterns: bool,
) -> Vec<u32> {
    let mut stated = Vec::new();
    for (index, member, cwd, _) in operands {
        let Some(landings) = stated_member_landings(
            member,
            absolute_names,
            excludes,
            strip_components,
            bsd_patterns,
        ) else {
            continue;
        };
        for landing in landings {
            let landing = resolve_fs_word_with_cwd(&Word::literal(landing), cwd.clone());
            if let Some(directory) = cwd {
                note_extracted_entries(
                    builder,
                    directory,
                    Some(std::slice::from_ref(&landing)),
                    false,
                );
            }
            stated.extend(fs_arg_effect(
                builder,
                ctx,
                model_node,
                *index,
                member,
                "filesystem.write",
                landing,
                {
                    let mut attributes = archive_member_output_attrs();
                    attributes.insert("recursive".into(), effinterp_proto::AttrValue::Bool(true));
                    attributes
                },
            ));
        }
    }
    stated
}

/// The paths below the extraction directory at which a named member and its
/// subtree may land, when [`named_member_writes`] states their writes.
/// bsdtar (`bsd_patterns`) reads a member as a pattern that `^` and `$`
/// anchor. With `--strip-components=N` a member's first N components go,
/// but the archive may spell the member with more: bsdtar matches `a/b`
/// against an archive's `./a/b` or `a/./b`, from which stripping takes one
/// component less of the name. So each of the member's first N+1 components
/// may head what lands, and a member of N or fewer components lands under
/// names it does not show.
fn stated_member_landings(
    member: &Word,
    absolute_names: bool,
    excludes: &[Word],
    strip_components: u32,
    bsd_patterns: bool,
) -> Option<Vec<String>> {
    let text = member.as_literal()?;
    if text.contains(['*', '?', '[', '\\'])
        || bsd_patterns && (text.starts_with('^') || text.ends_with('$'))
        || text.split('/').any(|part| part == "..")
        || tar_member_excluded(excludes, Some(text)) == Some(true)
    {
        return None;
    }
    let strip = strip_components as usize;
    if strip == 0 {
        let name = if absolute_names && text.starts_with('/') {
            text
        } else {
            text.trim_start_matches('/')
        };
        return (!name.is_empty()).then(|| vec![name.to_string()]);
    }
    if text.starts_with('/') {
        return None;
    }
    let mut name = text;
    while let Some(rest) = name.strip_prefix("./") {
        name = rest.trim_start_matches('/');
    }
    let components = name
        .strip_suffix('/')
        .unwrap_or(name)
        .split('/')
        .collect::<Vec<_>>();
    if components.len() <= strip
        || components
            .iter()
            .any(|component| component.is_empty() || *component == ".")
    {
        return None;
    }
    Some(
        (0..=strip)
            .map(|kept| components[strip - kept..].join("/"))
            .collect(),
    )
}
/// Member patterns, ambiguous path spellings and exact names are distinct
/// selectors. Only the last can witness a permission-preserving write here.
fn literal_tar_member(word: &Word) -> Option<&str> {
    let name = word.as_literal()?;
    (!name.contains(['*', '?', '[', '\\', '^', '$'])
        && !name.is_empty()
        && !name.starts_with('/')
        && name.split('/').all(|part| !matches!(part, "" | "..")))
    .then_some(name)
}
