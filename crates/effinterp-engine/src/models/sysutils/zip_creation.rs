use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, CoverageLevel, Domain, OsDialect,
    ProvenanceRef,
};

use super::{ZipAndGzip, bind_file_read_to_write};
use crate::builder::PlanBuilder;
use crate::models::archive::{
    ArchivePattern, ArchiveReadSelection, ArchiveSelectionDialect, archive_list,
};
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{
    arg_effect, operand_effect, program_input_attrs, program_output_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::find::anchored_exclusion_drops;
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

impl ZipAndGzip {
    /// ZIP creation reads member paths from argv or a recovered stdin list.
    /// For `zip -m`, only proven exclusions remove a member from the delete set.
    pub(super) fn plan_zip_creation(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
    ) {
        const STDIN_SPEC: FlagSpec<'static> = FlagSpec {
            allow_abbreviation: false,
            value_flags: &["-b", "--temp-path"],
            known_flags: &[
                "-@",
                "--names-stdin",
                "-q",
                "--quiet",
                "-j",
                "--junk-paths",
                "-0",
                "-1",
                "-2",
                "-3",
                "-4",
                "-5",
                "-6",
                "-7",
                "-8",
                "-9",
            ],
        };
        let parsed = scan(ctx.argv, &STDIN_SPEC);
        let parsed_zip = zip_arguments(ctx.argv);
        let filters = (!parsed_zip.informational && !parsed_zip.list_only)
            .then(|| zip_read_filters(builder, ctx, model_node, &parsed_zip))
            .flatten();
        if parsed_zip.stdin_list {
            if parsed_zip.informational || parsed_zip.list_only {
                return;
            }
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &["filesystem"],
                &parsed.unknown_flags,
            );
            if !parsed.unknown_flags.is_empty() {
                builder.argument_rejection(model_node, "zip may reject these arguments");
            }
            if let Some(directory) = parsed.value_of(&["-b", "--temp-path"]) {
                builder.boundary_with_coverage(
                    Boundary {
                        reason: BoundaryReason::MODEL_COVERAGE,
                        class: BoundaryClass::Unmodeled,
                        scope: effinterp_proto::BoundaryScope::Invocation,
                        affected_resource: Some(ctx.resolve_fs_word(directory)),
                        callee: None,
                        domains: vec![Domain::new("filesystem")],
                        provenance: vec![model_node],
                        limit: None,
                        detail: Some("zip may create an archive with a temporary name here".into()),
                    },
                    CoverageLevel::Partial,
                );
            }
            let Some((archive_index, archive_word)) = parsed_zip.archive else {
                unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    &["filesystem"],
                    &[(0, "zip requires an archive operand".into())],
                );
                return;
            };
            if archive_word.as_literal() == Some("-") {
                unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    &["filesystem"],
                    &[(
                        0,
                        "zip stdin member list with stdout archive is unmodeled".into(),
                    )],
                );
                return;
            }
            // Zip supplies .zip only when the archive's basename has no extension.
            let archive_word = match archive_word.as_literal() {
                Some(path) if !path.rsplit('/').next().unwrap_or(path).contains('.') => {
                    Word::literal(format!("{path}.zip"))
                }
                _ => (*archive_word).clone(),
            };
            let archive = operand_effect(
                builder,
                ctx,
                model_node,
                archive_index,
                &archive_word,
                "filesystem.write",
                Default::default(),
            );
            let Some(list) = ctx.stdin_literal() else {
                builder.boundary_with_coverage(
                    Boundary {
                        reason: BoundaryReason::INPUT_DETERMINED_ARGUMENTS,
                        class: BoundaryClass::Unresolved,
                        scope: effinterp_proto::BoundaryScope::Invocation,
                        affected_resource: None,
                        callee: None,
                        domains: vec![Domain::new("filesystem")],
                        provenance: vec![model_node],
                        limit: None,
                        detail: Some(
                            "zip member paths are selected by the unresolved stdin list".into(),
                        ),
                    },
                    CoverageLevel::Partial,
                );
                return;
            };
            let mut antecedents = vec![model_node];
            antecedents.extend(
                ctx.stdin
                    .into_iter()
                    .flat_map(|stdin| stdin.provenance.iter())
                    .copied(),
            );
            let list_node = builder.node(
                effinterp_proto::ProvenanceKind::ModelApplication {
                    model: self.id().into(),
                },
                &antecedents,
            );
            let members = parsed_zip
                .members
                .iter()
                .map(|(index, word)| (*index, (*word).clone()))
                .chain(
                    list.split_terminator('\n')
                        .filter(|line| !line.is_empty())
                        .map(|line| (0, Word::literal(line))),
                );
            for (index, member) in members {
                if !crate::nest::charge_analysis_steps(builder, ctx.nest.budget, 1, None) {
                    break;
                }
                let Some(attributes) = zip_read_attributes(&parsed_zip, filters.as_ref(), &member)
                else {
                    continue;
                };
                let source = operand_effect(
                    builder,
                    ctx,
                    list_node,
                    index,
                    &member,
                    "filesystem.read",
                    attributes,
                );
                if let (Some(source), Some(archive)) = (source, archive) {
                    bind_file_read_to_write(
                        builder,
                        list_node,
                        source,
                        archive,
                        parsed.unknown_flags.is_empty(),
                    );
                }
            }
            return;
        }
        // zip [flags] ARCHIVE files...
        let certified = parsed.unknown_flags.is_empty()
            && !parsed.has(&["-b", "--temp-path"])
            && ctx.argv.iter().all(|word| word.as_literal().is_some())
            && parsed.operands.len() >= 2
            && parsed
                .operands
                .iter()
                .all(|(_, word)| word.as_literal() != Some("-"))
            && builder.execution_is_exact(builder.current_execution());
        let archive = parsed_zip.archive.filter(|_| !parsed_zip.list_only);
        // A `-` archive is written to standard output, not to a file.
        let stdout_archive = archive.is_some_and(|(_, word)| word.as_literal() == Some("-"));
        let archive = archive
            .filter(|_| !stdout_archive)
            .and_then(|(index, archive)| {
                let archive = match archive.as_literal() {
                    Some(path) if !path.rsplit('/').next().unwrap_or(path).contains('.') => {
                        Word::literal(format!("{path}.zip"))
                    }
                    _ => archive.clone(),
                };
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    &archive,
                    "filesystem.write",
                    program_output_attrs(),
                )
            });
        // Each member's bytes end up in the archive the command writes.
        for &(index, file) in &parsed_zip.members {
            let Some(attributes) = zip_read_attributes(&parsed_zip, filters.as_ref(), file) else {
                continue;
            };
            let source = operand_effect(
                builder,
                ctx,
                model_node,
                index,
                file,
                "filesystem.read",
                attributes,
            );
            if let (Some(source), Some(archive)) = (source, archive) {
                bind_file_read_to_write(builder, model_node, source, archive, certified);
            } else if let Some(source) = source.filter(|_| stdout_archive) {
                use crate::flow::{BindEnd, FlowStage, PortBinding};
                builder.flow_stage(FlowStage {
                    execution: Some(builder.current_execution()),
                    effects: vec![source],
                    bindings: vec![PortBinding {
                        assurance: effinterp_proto::CausalAssurance::Conservative,
                        from: BindEnd::Effect(source),
                        to: BindEnd::Port(effinterp_proto::Port::Stdout),
                    }],
                    provenance: vec![model_node],
                });
            }
        }
        zip_move_deletions(builder, ctx, model_node, &parsed_zip);
    }
}

#[derive(Default)]
struct ZipReadFilters {
    excludes: Vec<ArchivePattern>,
    includes: Vec<String>,
}

fn zip_read_filters(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model: ProvenanceRef,
    parsed: &ZipArguments<'_>,
) -> Option<ZipReadFilters> {
    if parsed.read_patterns.is_empty() {
        return None;
    }
    for name in ["ZIP", "ZIPOPT"] {
        arg_effect(
            builder,
            ctx,
            model,
            0,
            "environment.read",
            effinterp_proto::ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::EnvironmentVariable {
                    name: name.into(),
                },
            },
            Default::default(),
        );
    }
    let mut filters = ZipReadFilters::default();
    let bracket_matching = ctx.os_dialect(builder) != OsDialect::Windows;
    let mut includes_known = true;
    for &(index, exclude, pattern) in &parsed.read_patterns {
        let patterns = match pattern {
            Some(pattern) if pattern.starts_with('@') => {
                let path = Word::literal(&pattern[1..]);
                operand_effect(
                    builder,
                    ctx,
                    model,
                    index,
                    &path,
                    "filesystem.read",
                    program_input_attrs(),
                );
                archive_list(builder, ctx, &path).text().map(|text| {
                    text.lines()
                        .filter(|line| !line.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
            }
            Some(pattern) => Some(vec![pattern.to_owned()]),
            None => None,
        };
        if let Some(patterns) = patterns {
            // Info-ZIP's Unix build enables bracket classes by default.
            // Windows requires an explicit switch before they are classes.
            if exclude {
                filters.excludes.extend(
                    patterns
                        .into_iter()
                        .filter(|pattern| bracket_matching || !pattern.contains('['))
                        .map(ArchivePattern::glob),
                );
            } else if !bracket_matching && patterns.iter().any(|pattern| pattern.contains('[')) {
                includes_known = false;
            } else {
                filters.includes.extend(patterns);
            }
        } else if !exclude {
            includes_known = false;
        }
    }
    if parsed.unknown
        || parsed.matching_changed
        || parsed.junk_paths
        || parsed.entry_mode
        || parsed.recurse_patterns
        || ["ZIP", "ZIPOPT"].into_iter().any(|name| {
            ctx.environment_value(name).is_some_and(|value| {
            !matches!(value, effinterp_proto::ResourceExpr::Literal { value } if value.is_empty())
        })
        })
    {
        return None;
    }
    if !includes_known {
        filters.includes.clear();
    }
    Some(filters)
}

fn zip_read_attributes(
    parsed: &ZipArguments<'_>,
    filters: Option<&ZipReadFilters>,
    file: &Word,
) -> Option<crate::models::common::Attrs> {
    let mut attributes = program_input_attrs();
    let recursive = parsed.recursive && !parsed.recurse_patterns;
    if recursive {
        attributes.insert("recursive".into(), AttrValue::Bool(true));
        attributes.insert("follow_links".into(), AttrValue::Bool(!parsed.symlinks));
    }
    if let Some(filters) = filters
        && let Some(name) = file
            .as_literal()
            .filter(|name| !name.contains(['*', '?', '[']))
        && let Some(selection) = ArchiveReadSelection::new(
            ArchiveSelectionDialect::Zip,
            name,
            filters.excludes.clone(),
            filters.includes.clone(),
        )
    {
        // If an operand spells a directory, an excluded directory entry
        // still allows a matching file inside it to be reached.
        if !recursive && name != "-" && selection.skips("") {
            return None;
        }
        selection.add_to(&mut attributes);
    }
    Some(attributes)
}

/// Info-ZIP's command line as far as `-m` deletion depends on it: the
/// archive, the input members, and the options that change which members are
/// removed. Options may follow operands; `--` ends them. A detached `-x` or
/// `-i` takes the words after it as a pattern list, ended by the next option
/// or a lone `@`. Short options cluster, including the two-letter ones
/// (`-rmsf`). Only a detached `-x` list ended by an option or the command
/// line is used to prove a member is kept; an attached pattern (`-xPAT`,
/// `--exclude=PAT`, `-x@file`), an `@`-ended list, or an include leaves the
/// selection unresolved.
#[derive(Default)]
struct ZipArguments<'a> {
    archive: Option<(u32, &'a Word)>,
    members: Vec<(u32, &'a Word)>,
    stdin_list: bool,
    informational: bool,
    moves: bool,
    recursive: bool,
    /// `-R`/`--recurse-patterns`: the operands are patterns matched across
    /// the current directory's tree, not paths.
    recurse_patterns: bool,
    /// `-y`/`--symlinks` stores a link as the link instead of what it names.
    symlinks: bool,
    junk_paths: bool,
    /// `-sf`/`--show-files` (and the Unicode variants) list and exit.
    list_only: bool,
    /// Modes whose operands are archive entries or that rewrite the archive
    /// alone: `-d`, `-U`, `-F`, `-FF`, `-FS`.
    entry_mode: bool,
    /// Detached `-x` list patterns; `None` for one that is not literal.
    exclusions: Vec<Option<&'a str>>,
    read_patterns: Vec<(u32, bool, Option<&'a str>)>,
    /// An include, a pattern-recursion (`-R`) selection, or an exclusion this
    /// does not prove narrows the members in a way not read here.
    selection_unresolved: bool,
    /// `-ws`, `-nw`, `-w` or `-ic` change how patterns match, or a symbolic
    /// word before `--` may be such an option.
    matching_changed: bool,
    unknown: bool,
}

fn zip_arguments(argv: &[Word]) -> ZipArguments<'_> {
    // Short options that take the rest of their word or the next word.
    const VALUE: &str = "bnstPZO";
    const BOOLEAN: &str = "0123456789ADJLSTXcefghjklmoqruvyz$";
    const LIST_ONLY: &[&str] = &["sf", "su", "sU"];
    const ENTRY_MODES: &[&str] = &["d", "U", "F", "FF", "FS"];
    const MATCHING: &[&str] = &["ws", "nw", "w", "ic"];
    const TWO_LETTER_BOOLEAN: &[&str] = &[
        "sc", "sd", "so", "sp", "sv", "sb", "la", "li", "ll", "lu", "db", "dc", "dd", "dg", "du",
        "dv", "fz", "AC", "AS", "MM",
    ];
    const TWO_LETTER_VALUE: &[&str] = &["tt", "TT", "lf", "ds"];
    const LONG_BOOLEAN: &[&str] = &[
        "--quiet",
        "--verbose",
        "--junk-paths",
        "--symlinks",
        "--test",
        "--no-extra",
        "--fix",
        "--grow",
        "--freshen",
        "--update",
        "--encrypt",
    ];
    const LONG_VALUE: &[&str] = &[
        "--temp-path",
        "--suffixes",
        "--from-date",
        "--before-date",
        "--password",
        "--compression-method",
        "--split-size",
        "--output-file",
        "--unzip-command",
        "--logfile-path",
    ];
    let mut parsed = ZipArguments::default();
    let mut options = true;
    // Whether the words that follow belong to a `-x` or `-i` list.
    let mut list: Option<bool> = None;
    let mut i = 1;
    while i < argv.len() {
        let word = &argv[i];
        let index = i as u32;
        i += 1;
        let prefix = word.literal_prefix();
        if options && word.as_literal().is_none() {
            parsed.matching_changed = true;
        }
        if list.is_some() && word.as_literal() == Some("@") {
            list = None;
            parsed.selection_unresolved = true;
            continue;
        }
        if !(options && prefix.starts_with('-') && prefix != "-") {
            match list {
                Some(exclude) => {
                    parsed
                        .read_patterns
                        .push((index, exclude, word.as_literal()));
                    if exclude {
                        parsed.exclusions.push(word.as_literal());
                    } else {
                        parsed.selection_unresolved = true;
                    }
                }
                None if parsed.archive.is_none() => parsed.archive = Some((index, word)),
                None => parsed.members.push((index, word)),
            }
            continue;
        }
        list = None;
        let Some(text) = word.as_literal() else {
            parsed.unknown = true;
            continue;
        };
        if text == "--" {
            options = false;
            continue;
        }
        if text.starts_with("--") {
            let (name, value) = match text.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (text, None),
            };
            match name {
                "--move" => parsed.moves = true,
                "--recurse-paths" => parsed.recursive = true,
                "--recurse-patterns" => {
                    parsed.recursive = true;
                    parsed.recurse_patterns = true;
                    parsed.selection_unresolved = true;
                }
                "--symlinks" => parsed.symlinks = true,
                "--exclude" | "--include" => match value {
                    Some(value) => {
                        parsed
                            .read_patterns
                            .push((index, name == "--exclude", Some(value)));
                        parsed.selection_unresolved = true;
                    }
                    None => list = Some(name == "--exclude"),
                },
                "--junk-paths" => parsed.junk_paths = true,
                "--show-files" if value.is_none() => parsed.list_only = true,
                "--names-stdin" if value.is_none() => parsed.stdin_list = true,
                "--help" | "--more-help" if value.is_none() => parsed.informational = true,
                "--delete" | "--copy-entries" => parsed.entry_mode = true,
                "--wild-stop-dirs" | "--no-wild" | "--ignore-case" => {
                    parsed.matching_changed = true
                }
                _ if LONG_BOOLEAN.contains(&text) => {}
                _ if LONG_VALUE.contains(&name) => {
                    if value.is_none() {
                        i += 1;
                    }
                }
                _ => parsed.unknown = true,
            }
            continue;
        }
        let letters = &text[1..];
        let mut offset = 0;
        while offset < letters.len() {
            let rest = &letters[offset..];
            let (option, width) = match rest.get(..2) {
                Some(two)
                    if LIST_ONLY.contains(&two)
                        || ENTRY_MODES.contains(&two)
                        || MATCHING.contains(&two)
                        || TWO_LETTER_BOOLEAN.contains(&two)
                        || TWO_LETTER_VALUE.contains(&two)
                        || two == "h2" =>
                {
                    (two, 2)
                }
                _ => {
                    let width = rest.chars().next().map_or(1, char::len_utf8);
                    (&rest[..width], width)
                }
            };
            offset += width;
            let attached = &letters[offset..];
            match option {
                "@" => parsed.stdin_list = true,
                "h" | "h2" | "?" => parsed.informational = true,
                _ if LIST_ONLY.contains(&option) => parsed.list_only = true,
                _ if ENTRY_MODES.contains(&option) => parsed.entry_mode = true,
                _ if MATCHING.contains(&option) => parsed.matching_changed = true,
                _ if TWO_LETTER_BOOLEAN.contains(&option) => {}
                _ if TWO_LETTER_VALUE.contains(&option) || VALUE.contains(option) => {
                    if attached.is_empty() {
                        i += 1;
                    }
                    break;
                }
                "x" | "i" => {
                    if attached.is_empty() {
                        list = Some(option == "x");
                    } else {
                        parsed
                            .read_patterns
                            .push((index, option == "x", Some(attached)));
                        parsed.selection_unresolved = true;
                    }
                    break;
                }
                "m" => parsed.moves = true,
                "r" => parsed.recursive = true,
                "R" => {
                    parsed.recursive = true;
                    parsed.recurse_patterns = true;
                    parsed.selection_unresolved = true;
                }
                "y" => parsed.symlinks = true,
                "j" => parsed.junk_paths = true,
                _ if BOOLEAN.contains(option) => {}
                _ => {
                    parsed.unknown = true;
                    break;
                }
            }
        }
    }
    parsed
}

/// `zip -m` deletes each input member once the archive is written, and `-r`
/// takes a directory member's whole tree with it. A member a literal `-x`
/// pattern matches under the default matching is kept, and only when every
/// option was read. Otherwise the deletion stays and a boundary says the
/// selection may be narrower.
fn zip_move_deletions(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    parsed: &ZipArguments<'_>,
) {
    if !parsed.moves || parsed.list_only || parsed.entry_mode {
        return;
    }
    let mut narrowed = parsed.unknown || parsed.selection_unresolved || parsed.matching_changed;
    // Only the default matching, over a command line read in full, proves an
    // exclusion drops a member.
    let proofs = !narrowed;
    for (index, member) in &parsed.members {
        let dropped = member.as_literal().filter(|_| proofs).and_then(|name| {
            parsed
                .exclusions
                .iter()
                .try_fold(false, |dropped, pattern| {
                    Some(dropped || anchored_exclusion_drops((*pattern)?, name)?)
                })
        });
        if dropped == Some(true) {
            continue;
        }
        narrowed |= !parsed.exclusions.is_empty();
        operand_effect(
            builder,
            ctx,
            model_node,
            *index,
            member,
            "filesystem.delete",
            std::collections::BTreeMap::from([(
                "recursive".into(),
                effinterp_proto::AttrValue::Bool(parsed.recursive),
            )]),
        );
    }
    if narrowed {
        builder.boundary(Boundary {
            reason: BoundaryReason::MODEL_COVERAGE,
            class: BoundaryClass::Unmodeled,
            scope: effinterp_proto::BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("filesystem")],
            provenance: vec![model_node],
            limit: None,
            detail: Some(
                "zip -m options or include/exclude patterns may narrow the members it deletes"
                    .into(),
            ),
        });
    }
}
