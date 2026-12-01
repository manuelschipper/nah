use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, OsDialect,
    ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::args::{
    Flag, FlagSpec, LongOptions, Scanned, scan, scan_getopt, strip_literal_prefix,
};
use crate::models::common::{
    attrs, filesystem_read_stdout_binding, fs_full_no_spawn, operand_effect, operands_read_stdin,
    program_input_attrs, program_output_attrs, record_rejected_options, stdin_stdout_binding,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// `sort [OPTION]... [FILE]...`: reads its file operands; `-o FILE` (not a
/// positional operand) writes the sorted result there instead of stdout.
pub(super) struct Sort;

const SORT_VALUE_FLAGS: &[&str] = &[
    "--batch-size",
    "--compress-program",
    "--random-source",
    "--sort",
    "-o",
    "--output",
    "-k",
    "--key",
    "-t",
    "--field-separator",
    "-T",
    "--temporary-directory",
    "-S",
    "--buffer-size",
    "--parallel",
    "--files0-from",
];

const SORT_KNOWN_FLAGS: &[&str] = &[
    "-n",
    "--numeric-sort",
    "-r",
    "--reverse",
    "-u",
    "--unique",
    "-f",
    "--ignore-case",
    "-c",
    "--check",
    "-C",
    "-m",
    "--merge",
    "-b",
    "--ignore-leading-blanks",
    "-d",
    "--dictionary-order",
    "-g",
    "--general-numeric-sort",
    "-h",
    "--human-numeric-sort",
    "-i",
    "--ignore-nonprinting",
    "-M",
    "--month-sort",
    "-R",
    "--random-sort",
    "-s",
    "--stable",
    "-V",
    "--version-sort",
    "-z",
    "--zero-terminated",
    "--debug",
    "--help",
    "--version",
];

const BSD_SORT_LONG_OPTIONS: &[&str] = &[
    "--batch-size",
    "--buffer-size",
    "--check",
    "--compress-program",
    "--debug",
    "--dictionary-order",
    "--field-separator",
    "--files0-from",
    "--general-numeric-sort",
    "--heapsort",
    "--help",
    "--human-numeric-sort",
    "--ignore-leading-blanks",
    "--ignore-case",
    "--ignore-nonprinting",
    "--key",
    "--merge",
    "--mergesort",
    "--mmap",
    "--month-sort",
    "--numeric-sort",
    "--output",
    "--parallel",
    "--qsort",
    "--radixsort",
    "--random-sort",
    "--random-source",
    "--reverse",
    "--sort",
    "--stable",
    "--temporary-directory",
    "--unique",
    "--version",
    "--version-sort",
    "--zero-terminated",
];

const SORT_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: SORT_VALUE_FLAGS,
    known_flags: SORT_KNOWN_FLAGS,
};

/// Which argv words are files after taking out option values, including the
/// executable selected by --compress-program.
pub(crate) fn sort_file_operands(argv: &[Word]) -> Option<Vec<u32>> {
    let scanned = scan(argv, &SORT_FLAGS);
    if !scanned.unknown_flags.is_empty()
        || scanned.has(&["--files0-from"])
        || scanned
            .flags
            .iter()
            .any(|flag| SORT_VALUE_FLAGS.contains(&flag.name) && flag.value.is_none())
    {
        return None;
    }
    Some(
        scanned
            .operands
            .into_iter()
            .map(|(index, _)| index)
            .collect(),
    )
}

fn sort_has_conflicting_ordering(scanned: &Scanned<'_>) -> bool {
    [
        scanned.has(&["-n", "--numeric-sort"]),
        scanned.has(&["-g", "--general-numeric-sort"]),
        scanned.has(&["-h", "--human-numeric-sort"]),
        scanned.has(&["-M", "--month-sort"]),
        scanned.has(&[
            "-d",
            "--dictionary-order",
            "-i",
            "--ignore-nonprinting",
            "-R",
            "--random-sort",
            "-V",
            "--version-sort",
        ]),
    ]
    .into_iter()
    .filter(|selected| *selected)
    .count()
        > 1
}

/// GNU sort can still read a short -o after a file in its traditional grammar.
fn take_traditional_output(scanned: &mut Scanned<'_>) {
    if scanned.dashdash.is_some() || scanned.has(&["-c", "-C", "--check"]) {
        return;
    }
    let mut operands = std::mem::take(&mut scanned.operands).into_iter();
    scanned.operands.extend(operands.next());
    while let Some((index, word)) = operands.next() {
        if !word.literal_prefix().starts_with("-o") {
            scanned.operands.push((index, word));
            continue;
        }
        let (value_index, value) = if word.as_literal() == Some("-o") {
            let Some((value_index, value)) = operands.next() else {
                scanned.operands.push((index, word));
                break;
            };
            (value_index, value.clone())
        } else {
            (index, strip_literal_prefix(word, 2))
        };
        scanned.flags.push(Flag {
            name: "-o",
            value: Some(value),
            index,
            value_index: Some(value_index),
        });
    }
}

impl CommandModel for Sort {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/sort@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["sort"]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let scanned = scan(argv, &SORT_FLAGS);
        if scanned.has(&["--files0-from"]) {
            return Vec::new();
        }
        let mut bindings = Vec::new();
        if operands_read_stdin(&scanned.operands) {
            bindings.push(stdin_stdout_binding());
        }
        if scanned
            .operands
            .iter()
            .any(|(_, operand)| operand.as_literal() != Some("-"))
        {
            bindings.push(filesystem_read_stdout_binding());
        }
        // `-o FILE` receives the sorted input in place of stdout.
        if scanned.has(&["-o", "--output"]) {
            for binding in &mut bindings {
                binding.to = crate::models::ModelBindingEnd::Effect {
                    operation: "filesystem.write".into(),
                    selection: effinterp_model_schema::EffectSelection::All,
                };
            }
        }
        bindings
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let value_indices = ctx.tracks_host_context_environment();
        let posix = ctx.environment_value("POSIXLY_CORRECT").is_some();
        let apple = ctx.utility_dialect(builder) == OsDialect::Macos;
        let long_options = apple.then_some(LongOptions {
            names: BSD_SORT_LONG_OPTIONS,
            synonyms: &[],
        });
        let mut scanned = scan_getopt(ctx.argv, &SORT_FLAGS, value_indices, long_options, posix);
        if posix && !apple {
            let configured = ctx
                .environment_value("_POSIX2_VERSION")
                .and_then(|version| match version {
                    ResourceExpr::Literal { value } => value.trim_start().parse::<i64>().ok(),
                    _ => None,
                });
            let version = configured.unwrap_or(if ctx.os_dialect(builder) == OsDialect::Macos {
                200112
            } else {
                200809
            });
            if !(200112..200809).contains(&version) {
                take_traditional_output(&mut scanned);
            }
        }
        let rejected = scanned.take_rejected_long_options(ctx.argv, |name| {
            BSD_SORT_LONG_OPTIONS
                .iter()
                .chain(SORT_VALUE_FLAGS)
                .chain(SORT_KNOWN_FLAGS)
                .any(|option| option.starts_with(name))
        });
        record_rejected_options(builder, model_node, &rejected);
        if scanned.informational(ctx.argv) {
            fs_full_no_spawn(builder);
            return;
        }
        if rejected.is_empty() && scanned.unknown_flags.is_empty() {
            use crate::locale_match::{LocaleCategory, record_invocation_locale_match};
            let fold = scanned.flags.iter().find(|flag| {
                matches!(flag.name, "-f" | "--ignore-case" | "-M" | "--month-sort")
                    || matches!(flag.name, "-k" | "--key")
                        && flag
                            .value
                            .as_ref()
                            .and_then(Word::as_literal)
                            .is_some_and(|key| key.contains(['f', 'M']))
                    || flag.name == "--sort"
                        && flag.value.as_ref().and_then(Word::as_literal) == Some("month")
            });
            if let Some(flag) = fold {
                record_invocation_locale_match(
                    builder,
                    ctx,
                    model_node,
                    flag.index,
                    "sort_fold_case",
                    LocaleCategory::CharacterType,
                );
            }
        }
        let has_files0_from = scanned.has(&["--files0-from"]);
        let files0_from = scanned.values_of(&["--files0-from"]).into_iter().last();
        let invalid_attached_value = scanned.flags.iter().any(|flag| {
            flag.name != "--check"
                && SORT_KNOWN_FLAGS.contains(&flag.name)
                && ctx.argv[flag.index as usize]
                    .as_literal()
                    .is_some_and(|word| word.starts_with("--") && word.contains('='))
        });
        let invalid_files0_from = has_files0_from
            && (files0_from.is_none()
                || files0_from.is_some_and(|(_, file)| file.as_literal() == Some(""))
                || !scanned.operands.is_empty()
                || invalid_attached_value);
        let conflicting_ordering = has_files0_from && sort_has_conflicting_ordering(&scanned);
        if invalid_files0_from || conflicting_ordering {
            let detail = if invalid_files0_from {
                "sort --files0-from has invalid flag/value or operand grammar"
            } else {
                "sort ordering modes are mutually exclusive"
            };
            builder.argument_rejection(model_node, detail);
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    class: BoundaryClass::Unsupported,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("filesystem")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(detail.into()),
                },
                CoverageLevel::Partial,
            );
        }
        if let Some((index, file)) = files0_from.filter(|(_, file)| file.as_literal() != Some("")) {
            let reviewed_files0_grammar = scanned.unknown_flags.is_empty()
                && scanned.flags.iter().all(|flag| {
                    flag.name == "--files0-from"
                        || !SORT_VALUE_FLAGS.contains(&flag.name)
                            && !matches!(
                                flag.name,
                                "-c" | "--check" | "-C" | "-m" | "--merge" | "--debug"
                            )
                });
            if file.as_literal() != Some("-") {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    file,
                    "filesystem.read",
                    if reviewed_files0_grammar {
                        program_input_attrs()
                    } else {
                        Default::default()
                    },
                );
            }
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::MODEL_COVERAGE,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: (file.as_literal() != Some("-"))
                        .then(|| ctx.resolve_fs_word(file)),
                    callee: None,
                    domains: vec![Domain::new("filesystem")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(
                        "sort input paths selected by the NUL-delimited file list are not statically recoverable"
                            .into(),
                    ),
                },
                CoverageLevel::Partial,
            );
        }
        if let Some((index, out)) = scanned.values_of(&["-o", "--output"]).last() {
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                out,
                "filesystem.write",
                program_output_attrs(),
            );
        }
        // sort opens its random source only when an effective ordering is
        // random. Without keys that is the global ordering (`-R`,
        // `--sort=random`). A key uses its own modifiers (`R` is random), and
        // inherits the global ordering only when it has none (GNU sort.c).
        let global_random = scanned.has(&["-R", "--random-sort"])
            || scanned
                .values_of(&["--sort"])
                .iter()
                .any(|(_, value)| value.as_literal() == Some("random"));
        let keys = scanned.values_of(&["-k", "--key"]);
        let random = if keys.is_empty() {
            global_random
        } else {
            keys.iter().any(|(_, key)| {
                let modifiers = key
                    .as_literal()
                    .unwrap_or_default()
                    .split(',')
                    .flat_map(|end| {
                        end.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.')
                            .chars()
                    })
                    .collect::<String>();
                modifiers.contains('R') || modifiers.is_empty() && global_random
            })
        };
        if random && let Some((index, source)) = scanned.values_of(&["--random-source"]).last() {
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                source,
                "filesystem.read",
                program_input_attrs(),
            );
        }
        for (index, directory) in scanned.values_of(&["-T", "--temporary-directory"]) {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                directory,
                "filesystem.write",
                attrs(&[("temporary_directory", true)]),
            );
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::MODEL_COVERAGE,
                    class: BoundaryClass::Unmodeled,
                    scope: BoundaryScope::Invocation,
                    affected_resource: Some(ctx.resolve_fs_word(directory)),
                    callee: None,
                    domains: vec![Domain::new("filesystem")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some("sort temporary file names are not statically recoverable".into()),
                },
                CoverageLevel::Partial,
            );
        }
        // With no operand, or `-`, standard input is what sort sorts, so
        // a file redirected onto it is program input as an operand is.
        if !has_files0_from
            && operands_read_stdin(&scanned.operands)
            && scanned.unknown_flags.is_empty()
        {
            builder.note_stdin_consumed();
        }
        for (index, operand) in &scanned.operands {
            if operand.as_literal() == Some("-") {
                continue;
            }
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                operand,
                "filesystem.read",
                if scanned.unknown_flags.is_empty() {
                    program_input_attrs()
                } else {
                    Default::default()
                },
            );
        }
        if scanned.has(&["-T", "--temporary-directory"]) {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
        } else {
            fs_full_no_spawn(builder);
        }
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem"],
            &scanned.unknown_flags,
        );
    }
}
