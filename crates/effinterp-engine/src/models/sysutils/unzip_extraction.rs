use effinterp_proto::{
    AttrValue, CausalAssurance, CoverageLevel, Domain, Port, ProvenanceRef, ResourceExpr,
    ResourceIdentity,
};

use super::ZipAndGzip;
use crate::builder::PlanBuilder;
use crate::flow::{BindEnd, FlowStage, PortBinding};
use crate::models::InvocationCtx;
use crate::models::archive::note_extracted_entries;
use crate::models::args::strip_literal_prefix;
use crate::models::common::{
    ARCHIVE_MEMBER_EXCLUDES, ARCHIVE_MEMBER_INCLUDES, ARCHIVE_MEMBER_MATCH, ARCHIVE_PATH_MODE,
    EXCLUDED_MEMBERS, EXTRACTS_ARCHIVE, EXTRACTS_FROM_ARCHIVE, JUNK_PATHS, LISTS_ZIP_ONLY,
    MEMBERS_STATED, archive_member_output_attrs, arg_effect, concrete_fs_path, fs_arg_effect,
    operand_effect, system_directory_program, unrecognized_arguments_boundary,
};
use crate::models::stream_decode::stream_transform;
use crate::word::Word;

impl ZipAndGzip {
    /// Unzip extraction applies `UNZIP` or `UNZIPOPT` before argv. Unresolved
    /// defaults leave a possible extraction even when argv asks for a listing.
    pub(super) fn plan_unzip_extraction(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
    ) {
        // Info-ZIP selects ZipInfo mode before reading defaults. In the
        // accepted reading, rejected leading words cannot hide that option.
        let zipinfo_start = ctx
            .argv
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, word)| !word.as_literal().is_some_and(rejected_unzip_long_option))
            .filter(|(_, word)| word.literal_prefix().starts_with("-Z"))
            .map(|(index, _)| index);
        let zipinfo = zipinfo_start.is_some();
        let mut rejected_option = zipinfo_start.is_some_and(|index| index > 1);
        let option_names = if zipinfo {
            ["ZIPINFO", "ZIPINFOOPT"]
        } else {
            ["UNZIP", "UNZIPOPT"]
        };
        // Environment defaults precede argv in the same option pass.
        // An unknown primary value may also select the alternate variable,
        // so retain both reads until observation settles the route.
        let mut options = Some(Vec::new());
        let unsets = ctx.nest.current_environment_unsets();
        for name in option_names {
            arg_effect(
                builder,
                ctx,
                model_node,
                0,
                "environment.read",
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
                },
                Default::default(),
            );
            if options.is_none() {
                continue;
            }
            match ctx.environment_value(name) {
                Some(ResourceExpr::Literal { value })
                    if value
                        .trim_start_matches(|c: char| c.is_ascii_whitespace())
                        .is_empty() => {}
                Some(ResourceExpr::Literal { value }) => {
                    options = unzip_option_words(&value, ctx.nest.limits.max_shell_words);
                    break;
                }
                None if unsets.contains(name) || ctx.nest.environment_is_closed() => {}
                _ => options = None,
            }
        }
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
        let mut unknown = Vec::new();
        if options.is_none() {
            unknown.push((
                0,
                format!(
                    "{}/{} effective options are unresolved",
                    option_names[0], option_names[1]
                ),
            ));
        }
        let mut args: Vec<(u32, Word)> = options
            .unwrap_or_default()
            .into_iter()
            .map(|word| (0, word))
            .collect();
        args.extend(
            ctx.argv
                .iter()
                .enumerate()
                .skip(zipinfo_start.unwrap_or(1))
                .map(|(i, word)| (i as u32, word.clone())),
        );
        let mut dir: Option<(u32, Word)> = None;
        let mut archive: Option<(u32, Word)> = None;
        let mut prints_help_or_version = false;
        // `-p` and `-c` extract members to stdout rather than to files.
        // `-l` lists the archive; a `-d` beside it does not extract.
        let mut to_stdout = false;
        let mut test_only = false;
        let mut comment_only = false;
        let mut list_level = 0usize;
        let mut negative = 0usize;
        // The members named after the archive, before any `-x` exclusion
        // list, and whether `-j` writes each under its own name alone.
        let mut members = Vec::new();
        let mut excluding = false;
        // The patterns after `-x`, whose members are not extracted.
        let mut exclusions = Vec::new();
        // A word after the archive other than a member, an exclusion or
        // `-d DIR`, such as a member pattern spelled like an option.
        let mut other_words = false;
        // `-n` never overwrites an existing file; `-o`, `-u` and `-f` are
        // the options that may replace one.
        let mut overwrite_none = false;
        let mut may_overwrite = false;
        let mut junk_paths = false;
        let mut parent_paths = false;
        let mut standard_member_matching = true;
        let apple = ctx.utility_dialect(builder) == effinterp_proto::OsDialect::Macos
            && system_directory_program(builder, &ctx.argv[0]);
        let mut bsd_member_options = !apple;
        let mut bsd_rejects_member = false;
        let mut i = 0;
        while i < args.len() {
            if zipinfo {
                // ZipInfo options are switches. The first non-option is
                // the archive, and the remainder cannot request extraction.
                if !args[i].1.literal_prefix().starts_with('-')
                    || args[i].1.as_literal() == Some("-")
                {
                    archive = Some(args[i].clone());
                    break;
                }
                i += 1;
                continue;
            }
            // Once the archive is named, -l/-v and exclusions are member
            // patterns. Only the first -d directive still selects a directory.
            if archive.is_some() {
                let (index, word) = &args[i];
                standard_member_matching &= word.as_literal().is_some();
                let prefix = word.literal_prefix();
                let dashed_member = word.as_literal().is_some_and(rejected_unzip_long_option);
                if prefix.starts_with("-d") {
                    if dir.is_none() {
                        dir = if word.as_literal() == Some("-d") {
                            i += 1;
                            args.get(i).cloned()
                        } else {
                            Some((*index, strip_literal_prefix(word, 2)))
                        };
                    } else if word.as_literal() == Some("-d") {
                        i += 1;
                    }
                } else if prefix.starts_with("-x") {
                    excluding = true;
                    other_words |= word.as_literal() != Some("-x");
                } else if prefix.starts_with('-') && !dashed_member {
                    bsd_member_options &= word.as_literal() != Some("--");
                    other_words = true;
                } else {
                    // Info-ZIP takes this as a member pattern. Libarchive
                    // also scans options after the archive and can refuse it.
                    bsd_rejects_member |= dashed_member && bsd_member_options;
                    if excluding {
                        exclusions.push(word.clone());
                    } else {
                        members.push(args[i].clone());
                    }
                }
                i += 1;
                continue;
            }
            let (index, word) = &args[i];
            if matches!(word.as_literal(), Some("--help" | "--version")) {
                prints_help_or_version = true;
                i += 1;
                continue;
            }
            // Info-ZIP supports --l and ---qt. With two leading dashes,
            // read only explicit negations, each of one short switch.
            // Otherwise a long name made of short letters could prove a
            // listing even when the unzip that runs reads it as one option.
            if word.literal_prefix().starts_with("--")
                && !word.as_literal().is_some_and(|text| {
                    let switches = text.trim_start_matches('-');
                    (text.starts_with("---")
                        || switches
                            .split('-')
                            .all(|cluster| cluster.trim_start_matches(['e', 'x']).len() <= 1))
                        && switches
                            .chars()
                            .all(|option| "-abCcDefjKLlMnoqptTuUvVWxXz$/:^".contains(option))
                })
            {
                if word.as_literal().is_some_and(rejected_unzip_long_option) {
                    rejected_option = true;
                } else {
                    unknown.push((*index, "unresolved unzip long option".into()));
                }
                i += 1;
                continue;
            }
            match word.as_literal() {
                Some(t) if t.starts_with('-') && t != "-" => {
                    for (offset, option) in t[1..].char_indices() {
                        match option {
                            '-' => {
                                negative += 1;
                                continue;
                            }
                            // Info-ZIP leaves a pending negation through these
                            // no-op extraction switches.
                            'e' | 'x' => continue,
                            'h' => prints_help_or_version = true,
                            'd' | 'P' => {
                                let value = if offset + 2 < t.len() {
                                    Some((args[i].0, strip_literal_prefix(&args[i].1, offset + 2)))
                                } else {
                                    i += 1;
                                    args.get(i).cloned()
                                };
                                if option == 'd' {
                                    dir = value;
                                }
                                negative = 0;
                                break;
                            }
                            // -l and -v share a listing counter. A '-' inside
                            // the cluster subtracts from it, even in --l.
                            'l' | 'v' => {
                                list_level = if negative > 0 {
                                    list_level.saturating_sub(negative)
                                } else if option == 'v' && list_level == 0 {
                                    2
                                } else {
                                    list_level + 1
                                };
                            }
                            'p' | 'c' => to_stdout = negative == 0,
                            't' => test_only = negative == 0,
                            'z' => comment_only = negative == 0,
                            'j' => junk_paths = negative == 0,
                            ':' => parent_paths = negative == 0,
                            'C' | 'L' | 'U' | 'W' | '^' => standard_member_matching = false,
                            'n' => overwrite_none = negative == 0,
                            'o' | 'u' | 'f' => may_overwrite = true,
                            _ => {}
                        }
                        negative = 0;
                    }
                    i += 1;
                }
                _ => {
                    if archive.is_none() {
                        archive = Some(args[i].clone());
                    }
                    i += 1;
                }
            }
        }
        if rejected_option {
            builder.argument_rejection(model_node, "unzip rejects an unknown option");
        } else if bsd_rejects_member {
            builder.argument_rejection(
                model_node,
                "libarchive unzip may reject a dashed member as an unknown option",
            );
        }
        let options_known = unknown.is_empty();
        unrecognized_arguments_boundary(builder, model_node, &["filesystem", "process"], &unknown);
        if options_known && (prints_help_or_version || archive.is_none()) {
            return;
        }
        // BusyBox unzip accepts a lone dash as the archive on stdin.
        let archive_on_stdin = archive
            .as_ref()
            .is_some_and(|(_, word)| word.as_literal() == Some("-"));
        // Whether the members unzip unpacks come from a file on disk, as
        // `ar p` and `tar -xO` say; asked before its member writes join the
        // plan, since they are not earlier steps of the call.
        let unpacked_from = archive.as_ref().and_then(|(_, word)| {
            crate::models::stream_decode::unpacked_from_files_attr(builder, ctx, [word])
        });
        let read = archive
            .as_ref()
            .filter(|_| !archive_on_stdin)
            .and_then(|(index, arch)| {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    arch,
                    "filesystem.read",
                    Default::default(),
                )
            });
        if zipinfo || (list_level > 0 || test_only || comment_only) && options_known {
            return;
        }
        let escapes = parent_paths && !junk_paths && (!to_stdout || !options_known);
        let (target_index, target_word) = dir.unwrap_or_else(|| (0, Word::literal(".")));
        let target_directory = crate::models::archive::extraction_directory(
            builder,
            ctx,
            model_node,
            &target_word,
            crate::models::archive::ExtractionBase::WorkingDirectory,
        );
        let target = target_directory.scope();
        // A named member is written at its name under the directory, or at
        // its last component with -j, with its subtree when it is a folder.
        // A member that is a pattern (Info-ZIP matches wildcards) or climbs
        // with `..` keeps only the directory-wide write.
        let mut named = members
            .iter()
            .filter_map(|(index, member)| {
                let text = member.as_literal()?;
                if text.contains(['*', '?', '[', '\\']) || text.split('/').any(|part| part == "..")
                {
                    return None;
                }
                let name = if junk_paths {
                    text.rsplit('/').next().unwrap_or(text)
                } else {
                    text.trim_start_matches('/')
                };
                (!name.is_empty()).then_some((*index, member, name))
            })
            .collect::<Vec<_>>();
        let states_members = !to_stdout && options_known;
        let listed_archive = archive
            .as_ref()
            .filter(|_| states_members && !archive_on_stdin && !other_words)
            .and_then(|(_, word)| {
                concrete_fs_path(&crate::paths::resolve_fs_word_with_cwd(
                    word,
                    ctx.cwd_resource(),
                ))
            });
        let select_by_pattern = listed_archive.is_some()
            && standard_member_matching
            && archive
                .as_ref()
                .and_then(|(_, word)| word.as_literal())
                .is_some_and(|path| !path.contains(['*', '?', '[', '\\']))
            && (escapes || named.len() != members.len() || !exclusions.is_empty());
        if select_by_pattern {
            named.retain(|(_, member, _)| {
                member.as_literal().is_none_or(|name| {
                    !name.is_ascii()
                        || name.starts_with('/')
                        || !exclusions
                            .iter()
                            .filter_map(Word::as_literal)
                            .any(|pattern| {
                                effinterp_proto::archive_glob_match(pattern, name) == Ok(true)
                            })
                })
            });
        }
        // Info-ZIP makes the `-d` directory. Members printed to stdout land
        // nowhere; named members land at their names, and otherwise any
        // member may.
        if !to_stdout || !options_known {
            let directory =
                crate::paths::resolve_fs_word_with_cwd(&target_word, ctx.cwd_resource());
            let landings = (states_members
                && !other_words
                && !members.is_empty()
                && named.len() == members.len())
            .then(|| {
                named
                    .iter()
                    .map(|(_, _, name)| {
                        crate::paths::resolve_fs_word_with_cwd(
                            &Word::literal(*name),
                            Some(directory.clone()),
                        )
                    })
                    .collect::<Vec<_>>()
            });
            note_extracted_entries(builder, &directory, landings.as_deref(), true);
        }
        // Every member is named and gets a write of its own, so the
        // directory-wide write holds no other entry.
        let mut attributes = archive_member_output_attrs();
        if !options_known || archive_on_stdin || escapes {
            attributes.insert("archive_extraction".into(), AttrValue::Bool(true));
        }
        if escapes {
            attributes.insert(ARCHIVE_PATH_MODE.into(), AttrValue::String("parent".into()));
        }
        let every_member_stated = states_members
            && !escapes
            && !other_words
            && !members.is_empty()
            && named.len() == members.len();
        if every_member_stated {
            attributes.insert(MEMBERS_STATED.into(), AttrValue::Bool(true));
        }
        // Match selectors against stored names before applying -j.
        if let Some(path) = listed_archive
            .filter(|_| members.is_empty() || select_by_pattern && !every_member_stated)
        {
            let archive = if members.is_empty() {
                EXTRACTS_ARCHIVE
            } else {
                EXTRACTS_FROM_ARCHIVE
            };
            attributes.insert(archive.into(), AttrValue::String(path));
            if junk_paths {
                attributes.insert(JUNK_PATHS.into(), AttrValue::Bool(true));
            }
            if select_by_pattern {
                attributes.insert(LISTS_ZIP_ONLY.into(), AttrValue::Bool(true));
                attributes.insert(
                    ARCHIVE_MEMBER_MATCH.into(),
                    AttrValue::String("path_glob".into()),
                );
                if !members.is_empty() {
                    let includes = members
                        .iter()
                        .filter_map(|(_, word)| word.as_literal())
                        .map(|text| AttrValue::String(text.into()))
                        .collect();
                    attributes.insert(ARCHIVE_MEMBER_INCLUDES.into(), AttrValue::List(includes));
                }
                if !exclusions.is_empty() {
                    let excludes = exclusions
                        .iter()
                        .filter_map(Word::as_literal)
                        .map(|text| AttrValue::String(text.into()))
                        .collect();
                    attributes.insert(ARCHIVE_MEMBER_EXCLUDES.into(), AttrValue::List(excludes));
                }
            }
            // Info-ZIP matches an exclusion against each member's stored
            // name; a pattern without wildcards drops the member it spells.
            let excluded = exclusions
                .iter()
                .filter_map(Word::as_literal)
                .filter(|pattern| !pattern.is_empty() && !pattern.contains(['*', '?', '[', '\\']))
                .map(|pattern| AttrValue::String(pattern.into()))
                .collect::<Vec<_>>();
            if !excluded.is_empty() {
                attributes.insert(EXCLUDED_MEMBERS.into(), AttrValue::List(excluded));
            }
        }
        if overwrite_none
            && !may_overwrite
            && options_known
            && ctx.argv.iter().all(|word| word.as_literal().is_some())
        {
            attributes.insert("keeps_existing_files".into(), AttrValue::Bool(true));
        }
        let attributes = target_directory.mark(attributes);
        let write = if archive_on_stdin && to_stdout && options_known {
            None
        } else if ctx.tracks_host_context_environment() {
            fs_arg_effect(
                builder,
                ctx,
                model_node,
                target_index,
                &target_word,
                "filesystem.write",
                target,
                attributes,
            )
        } else {
            arg_effect(
                builder,
                ctx,
                model_node,
                0,
                "filesystem.write",
                target,
                attributes,
            )
        };
        let mut member_writes = Vec::new();
        if states_members {
            let directory =
                crate::paths::resolve_fs_word_with_cwd(&target_word, ctx.cwd_resource());
            for (index, member, name) in named {
                member_writes.extend(fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    member,
                    "filesystem.write",
                    crate::paths::resolve_fs_word_with_cwd(
                        &Word::literal(name),
                        Some(directory.clone()),
                    ),
                    {
                        let mut attributes = archive_member_output_attrs();
                        attributes.insert("recursive".into(), AttrValue::Bool(true));
                        attributes
                    },
                ));
            }
        }
        // Extracted members carry the archive's bytes, to stdout or to files.
        let Some(from) = read
            .map(BindEnd::Effect)
            .or_else(|| archive_on_stdin.then_some(BindEnd::Port(Port::Stdin)))
        else {
            return;
        };
        member_writes.extend(write.filter(|_| !to_stdout || !options_known));
        if !member_writes.is_empty() {
            builder.flow_stage(FlowStage {
                execution: Some(builder.current_execution()),
                effects: read
                    .into_iter()
                    .chain(member_writes.iter().copied())
                    .collect(),
                bindings: member_writes
                    .into_iter()
                    .map(|write| PortBinding {
                        assurance: CausalAssurance::Conservative,
                        from: from.clone(),
                        to: BindEnd::Effect(write),
                    })
                    .collect(),
                provenance: vec![model_node],
            });
        }
        if to_stdout {
            let mut effects = read.into_iter().collect::<Vec<_>>();
            let mut bindings = vec![PortBinding {
                assurance: CausalAssurance::Conservative,
                from: from.clone(),
                to: BindEnd::Port(Port::Stdout),
            }];
            // Like `tar -xO`, the members written to stdout are decompressed
            // archive content.
            let attributes = [
                ("transform", "extract"),
                ("format", "zip"),
                ("selection", "archive_member"),
            ]
            .into_iter()
            .chain(unpacked_from)
            .collect::<Vec<_>>();
            if let Some(transform) = stream_transform(builder, ctx, model_node, &attributes) {
                effects.push(transform);
                bindings.extend([
                    PortBinding {
                        assurance: CausalAssurance::Conservative,
                        from,
                        to: BindEnd::Effect(transform),
                    },
                    PortBinding {
                        assurance: CausalAssurance::Conservative,
                        from: BindEnd::Effect(transform),
                        to: BindEnd::Port(Port::Stdout),
                    },
                ]);
            }
            builder.flow_stage(FlowStage {
                execution: Some(builder.current_execution()),
                effects,
                bindings,
                provenance: vec![model_node],
            });
        }
    }
}

/// Info-ZIP can read a double dash as negation of a short switch. Only
/// discard words with a switch the reviewed implementations reject even in
/// that reading. The encoding, password and directory switches can take the
/// rest of the word as data.
fn rejected_unzip_long_option(word: &str) -> bool {
    let Some(switches) = word.strip_prefix("--") else {
        return false;
    };
    !switches.contains('h')
        && switches
            .chars()
            .take_while(|option| !"dIOP".contains(*option))
            .any(|option| matches!(option, 'k' | 'w'))
}

/// Info-ZIP splits environment options on whitespace, with double-quoted
/// words and backslash escapes inside those quotes. It does not expand shell
/// variables or single quotes. Unrecoverable input cannot prove listing mode.
fn unzip_option_words(value: &str, limit: u64) -> Option<Vec<Word>> {
    let mut words = Vec::new();
    let mut chars = value.chars().peekable();
    while let Some(first) = chars.next() {
        if first.is_ascii_whitespace() {
            continue;
        }
        if words.len() as u64 >= limit {
            return None;
        }
        let mut word = String::new();
        if first == '"' {
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => word.push(chars.next()?),
                    c => word.push(c),
                }
            }
        } else {
            word.push(first);
            while chars.peek().is_some_and(|c| !c.is_ascii_whitespace()) {
                word.push(chars.next().unwrap());
            }
        }
        words.push(Word::literal(word));
    }
    Some(words)
}
