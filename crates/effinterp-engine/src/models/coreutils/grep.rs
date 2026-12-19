use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, OsDialect,
    ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::args::{Flag, FlagSpec, LongOptions, Scanned, scan_getopt};
use crate::models::common::{
    attrs, boundary, fs_full_no_spawn, operand_effect, operands_read_stdin, program_input_attrs,
    record_rejected_options, system_directory_program, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// `grep [OPTION]... PATTERN [FILE]...`: reads its file operands, or the
/// working directory when a recursive search names none. Without `-e`/`-f`
/// the first operand is the pattern, not a file; `-f FILE` and
/// `--exclude-from FILE` read pattern/exclusion-list files of their own.
pub(super) struct Grep;

const GNU_GREP_LONG_OPTIONS: &[&str] = &[
    "--basic-regexp",
    "--extended-regexp",
    "--fixed-regexp",
    "--fixed-strings",
    "--perl-regexp",
    "--after-context",
    "--before-context",
    "--binary-files",
    "--byte-offset",
    "--context",
    "--color",
    "--colour",
    "--count",
    "--devices",
    "--directories",
    "--exclude",
    "--exclude-from",
    "--exclude-dir",
    "--file",
    "--files-with-matches",
    "--files-without-match",
    "--group-separator",
    "--help",
    "--include",
    "--ignore-case",
    "--no-ignore-case",
    "--initial-tab",
    "--label",
    "--line-buffered",
    "--line-number",
    "--line-regexp",
    "--max-count",
    "--no-filename",
    "--no-group-separator",
    "--no-messages",
    "--null",
    "--null-data",
    "--only-matching",
    "--quiet",
    "--recursive",
    "--dereference-recursive",
    "--regexp",
    "--invert-match",
    "--silent",
    "--text",
    "--binary",
    "--unix-byte-offsets",
    "--version",
    "--with-filename",
    "--word-regexp",
];

const BSD_GREP_LONG_OPTIONS: &[&str] = &[
    "--binary-files",
    "--help",
    "--mmap",
    "--line-buffered",
    "--label",
    "--null",
    "--color",
    "--colour",
    "--exclude",
    "--include",
    "--exclude-dir",
    "--include-dir",
    "--after-context",
    "--text",
    "--before-context",
    "--byte-offset",
    "--context",
    "--count",
    "--devices",
    "--directories",
    "--extended-regexp",
    "--regexp",
    "--fixed-strings",
    "--file",
    "--basic-regexp",
    "--no-filename",
    "--with-filename",
    "--ignore-case",
    "--bz2decompress",
    "--files-with-matches",
    "--files-without-match",
    "--max-count",
    "--lzma",
    "--line-number",
    "--only-matching",
    "--quiet",
    "--silent",
    "--recursive",
    "--no-messages",
    "--binary",
    "--unix-byte-offsets",
    "--invert-match",
    "--version",
    "--word-regexp",
    "--line-regexp",
    "--xz",
    "--null-data",
    "--decompress",
];

const GNU_GREP_SYNONYMS: &[(&str, &str)] = &[
    ("--colour", "--color"),
    ("--fixed-regexp", "--fixed-strings"),
    ("--silent", "--quiet"),
];

const GREP_VALUE_FLAGS: &[&str] = &[
    "-e",
    "--regexp",
    "-f",
    "--file",
    "-A",
    "--after-context",
    "-B",
    "--before-context",
    "-C",
    "--context",
    "-m",
    "--max-count",
    "-d",
    "--directories",
    "-D",
    "--devices",
    "--include",
    "--exclude",
    "--exclude-from",
    "--exclude-dir",
    "--color",
    "--colour",
    "--binary-files",
    "--label",
];

const GREP_NO_VALUE_FLAGS: &[&str] = &[
    "-i",
    "--ignore-case",
    "-v",
    "--invert-match",
    "-w",
    "--word-regexp",
    "-x",
    "--line-regexp",
    "-c",
    "--count",
    "-l",
    "--files-with-matches",
    "-L",
    "--files-without-match",
    "-n",
    "--line-number",
    "-H",
    "--with-filename",
    "-h",
    "--no-filename",
    "-o",
    "--only-matching",
    "-q",
    "--quiet",
    "--silent",
    "-r",
    "--recursive",
    "-R",
    "--dereference-recursive",
    "-s",
    "--no-messages",
    "-z",
    "--null-data",
    "-Z",
    "--null",
    "-E",
    "--extended-regexp",
    "-F",
    "--fixed-strings",
    "-G",
    "--basic-regexp",
    "-P",
    "--perl-regexp",
    "-a",
    "--text",
    "-I",
    "-u",
    "--unix-byte-offsets",
    "-b",
    "--byte-offset",
    "-T",
    "--initial-tab",
    "-U",
    "--binary",
    "-y",
    "--help",
    "--version",
];

fn grep_invalid_grammar(
    scanned: &Scanned<'_>,
    command: Option<&str>,
    invalid_attached_value: bool,
) -> bool {
    let missing_value = scanned
        .flags
        .iter()
        .any(|flag| GREP_VALUE_FLAGS.contains(&flag.name) && flag.value.is_none());
    let empty_control_file = scanned.flags.iter().any(|flag| {
        matches!(flag.name, "-f" | "--file" | "--exclude-from")
            && flag.value.as_ref().and_then(Word::as_literal) == Some("")
    });
    let command = command.and_then(|name| name.rsplit('/').next());
    let matcher_count = [
        scanned.has(&["-E", "--extended-regexp"]) || command == Some("egrep"),
        scanned.has(&["-F", "--fixed-strings"]) || command == Some("fgrep"),
        scanned.has(&["-G", "--basic-regexp"]),
        scanned.has(&["-P", "--perl-regexp"]),
    ]
    .into_iter()
    .filter(|selected| *selected)
    .count();
    let has_pattern_flag = scanned.has(&["-e", "--regexp", "-f", "--file"]);
    missing_value
        || empty_control_file
        || invalid_attached_value
        || matcher_count > 1
        || !has_pattern_flag && scanned.operands.is_empty()
}

/// GNU grep's `--color` takes only an attached optional value and changes
/// highlighting, never which lines print, so a literal `--color=WHEN` it
/// accepts keeps the reviewed output modes.
fn grep_color_when(flag: &Flag<'_>) -> bool {
    matches!(flag.name, "--color" | "--colour")
        && flag.value_index == Some(flag.index)
        && matches!(
            flag.value.as_ref().and_then(Word::as_literal),
            Some("always" | "yes" | "force" | "never" | "no" | "none" | "auto" | "tty" | "if-tty")
        )
}

fn grep_reviewed_options(
    scanned: &Scanned<'_>,
    command: Option<&str>,
    invalid_attached_value: bool,
) -> bool {
    scanned.unknown_flags.is_empty()
        && !grep_invalid_grammar(scanned, command, invalid_attached_value)
        && !scanned
            .flags
            .iter()
            .filter(|flag| !grep_color_when(flag))
            .any(|flag| {
                if flag
                    .value
                    .as_ref()
                    .is_some_and(|value| value.as_literal().is_none())
                {
                    return true;
                }
                if matches!(
                    flag.name,
                    "-A" | "--after-context" | "-B" | "--before-context" | "-C" | "--context"
                ) {
                    return !flag
                        .value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_some_and(|value| {
                            !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
                        });
                }
                matches!(
                    flag.name,
                    "-m" | "--max-count"
                        | "-d"
                        | "--directories"
                        | "-D"
                        | "--devices"
                        | "--color"
                        | "--colour"
                        | "--binary-files"
                )
            })
}

const GREP_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: GREP_VALUE_FLAGS,
    known_flags: GREP_NO_VALUE_FLAGS,
};

const GNU_GREP_OPTIONS: LongOptions<'static> = LongOptions {
    names: GNU_GREP_LONG_OPTIONS,
    synonyms: GNU_GREP_SYNONYMS,
};

const BSD_GREP_OPTIONS: LongOptions<'static> = LongOptions {
    names: BSD_GREP_LONG_OPTIONS,
    synonyms: &[],
};

impl CommandModel for Grep {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "gnu/grep@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["grep", "egrep", "fgrep"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let dialect = ctx.utility_dialect(builder);
        let options_first = ctx.environment_value("POSIXLY_CORRECT").is_some();
        // A grep that reads its stdin and prints whole lines prints some of
        // the names a listing piped into it printed.
        if let Some(paths) = ctx.stdin.and_then(|stdin| stdin.paths.as_ref())
            && paths.delimiter != crate::models::PrintedPathDelimiter::Nul
            && ctx.environment_value("GREP_OPTIONS").is_none()
            && grep_prints_whole_stdin_lines(&scan_getopt(
                ctx.argv,
                &GREP_SPEC,
                false,
                Some(if dialect == OsDialect::Macos {
                    BSD_GREP_OPTIONS
                } else {
                    GNU_GREP_OPTIONS
                }),
                options_first,
            ))
        {
            builder.record_stdout_paths(crate::models::PrintedPaths {
                filtered: true,
                ..paths.clone()
            });
        }
        if dialect != OsDialect::Macos || self.resolved_gnu_program(builder) {
            let dialect = if dialect == OsDialect::Macos {
                OsDialect::Linux
            } else {
                dialect
            };
            Self::apply_dialect(builder, ctx, model_node, dialect, false, options_first);
            return;
        }
        let keep_gnu = !system_directory_program(builder, &ctx.argv[0])
            && gnu_long_options_add_a_reading(ctx.argv, options_first);
        Self::apply_dialect(builder, ctx, model_node, dialect, keep_gnu, options_first);
        if keep_gnu {
            Self::apply_dialect(
                builder,
                ctx,
                model_node,
                OsDialect::Linux,
                true,
                options_first,
            );
            boundary(
                builder,
                model_node,
                BoundaryReason::ENVIRONMENT_CONFIGURATION,
                BoundaryClass::Unresolved,
                &["filesystem"],
                "executable evidence does not distinguish Apple grep from GNU grep",
            );
        }
    }
}

/// Whether `grep` with these options reads only its stdin and prints each
/// matching line whole: one pattern, as an operand or `-e`, and no option but
/// the matching ones (`-v`, `-i`, `-E`, `-F`, `-G`, `-w`, `-x`), so no prefix,
/// count, part of a line or file name is printed.
fn grep_prints_whole_stdin_lines(scanned: &Scanned<'_>) -> bool {
    let patterns = scanned
        .flags
        .iter()
        .filter(|flag| matches!(flag.name, "-e" | "--regexp"))
        .count();
    scanned.unknown_flags.is_empty()
        && scanned.flags.iter().all(|flag| {
            matches!(
                flag.name,
                "-e" | "--regexp"
                    | "-v"
                    | "--invert-match"
                    | "-i"
                    | "--ignore-case"
                    | "-E"
                    | "--extended-regexp"
                    | "-F"
                    | "--fixed-strings"
                    | "-G"
                    | "--basic-regexp"
                    | "-w"
                    | "--word-regexp"
                    | "-x"
                    | "--line-regexp"
            )
        })
        && scanned.operands.len() == usize::from(patterns == 0)
}

fn gnu_long_options_add_a_reading(argv: &[Word], options_first: bool) -> bool {
    let bsd = scan_getopt(
        argv,
        &GREP_SPEC,
        false,
        Some(BSD_GREP_OPTIONS),
        options_first,
    );
    if bsd.unknown_flags.is_empty() {
        return false;
    }
    let gnu = scan_getopt(
        argv,
        &GREP_SPEC,
        false,
        Some(GNU_GREP_OPTIONS),
        options_first,
    );
    gnu.flags.iter().any(|flag| {
        flag.name.starts_with("--")
            && bsd
                .unknown_flags
                .binary_search_by_key(&flag.index, |(index, _)| *index)
                .is_ok()
    })
}

impl Grep {
    fn resolved_gnu_program(&self, builder: &PlanBuilder) -> bool {
        builder.certified_executable.as_deref().is_some_and(|path| {
            let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
            let base = crate::models::utility_base(name);
            self.command_names().contains(&base) && (base != name || directory.ends_with("/gnubin"))
        })
    }

    fn apply_dialect(
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        dialect: OsDialect,
        implementation_unestablished: bool,
        options_first: bool,
    ) {
        let long_options = if dialect == OsDialect::Macos {
            BSD_GREP_OPTIONS
        } else {
            GNU_GREP_OPTIONS
        };
        // An unquoted `--include=*.ts` is a glob word to the shell, which
        // passes it on as written unless a file of that very name exists, so
        // it is the option it spells and not a path operand.
        let mut argv = ctx
            .argv
            .iter()
            .map(|word| match word.parts.as_slice() {
                [crate::word::WordPart::Glob(pattern)]
                    if pattern.split_once('=').is_some_and(|(name, _)| {
                        matches!(
                            long_options.resolve(name),
                            Some("--include" | "--exclude" | "--exclude-dir")
                        )
                    }) =>
                {
                    Word::literal(pattern.as_str())
                }
                _ => word.clone(),
            })
            .collect::<Vec<_>>();
        // Color values are attached only. BSD's bare --context also leaves
        // the next word alone, where GNU consumes it. Supply their defaults
        // for scanning, retaining both context interpretations with a boundary.
        let mut optional_context = Vec::new();
        loop {
            let scanned = scan_getopt(&argv, &GREP_SPEC, false, Some(long_options), options_first);
            let indices = scanned
                .flags
                .iter()
                .filter(|flag| {
                    (matches!(flag.name, "--color" | "--colour")
                        || flag.name == "--context" && dialect != OsDialect::Linux)
                        && flag.value_index != Some(flag.index)
                })
                .map(|flag| (flag.index, flag.name == "--context"))
                .collect::<Vec<_>>();
            if indices.is_empty() {
                break;
            }
            for (index, context) in indices {
                let option = argv[index as usize].render_raw();
                let value = if context { "2" } else { "auto" };
                argv[index as usize] = Word::literal(format!("{option}={value}"));
                if context {
                    optional_context.push(index);
                }
            }
        }
        let mut scanned = scan_getopt(
            &argv,
            &GREP_SPEC,
            ctx.tracks_host_context_environment(),
            Some(long_options),
            options_first,
        );
        let other_implementation_possible = implementation_unestablished
            || dialect == OsDialect::Unknown
            || dialect == OsDialect::Macos && !system_directory_program(builder, &ctx.argv[0]);
        let rejected = scanned.take_rejected_long_options(&argv, |name| {
            long_options
                .names
                .iter()
                .any(|option| option.starts_with(name))
                || other_implementation_possible
                    && GNU_GREP_LONG_OPTIONS
                        .iter()
                        .chain(BSD_GREP_LONG_OPTIONS)
                        .any(|option| option.starts_with(name))
        });
        record_rejected_options(builder, model_node, &rejected);
        if scanned.informational(&argv) {
            fs_full_no_spawn(builder);
            return;
        }
        let recursive = scanned
            .flags
            .iter()
            .rev()
            .find(|flag| {
                matches!(
                    flag.name,
                    "-r" | "--recursive"
                        | "-R"
                        | "--dereference-recursive"
                        | "-d"
                        | "--directories"
                )
            })
            .is_some_and(|flag| {
                // Only read and skip rule out recursion; BSD folds their case.
                // Other values retain possible recursion with the option boundary.
                !matches!(flag.name, "-d" | "--directories")
                    || flag
                        .value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_none_or(|mode| {
                            !mode.eq_ignore_ascii_case("read") && !mode.eq_ignore_ascii_case("skip")
                        })
            });
        let command = crate::models::utility_name(ctx.argv, ctx.os_dialect(builder));
        let command = Some(command.as_ref());
        let invalid_attached_value = scanned.flags.iter().any(|flag| {
            GREP_NO_VALUE_FLAGS.contains(&flag.name)
                && argv[flag.index as usize]
                    .as_literal()
                    .is_some_and(|word| word.starts_with("--") && word.contains('='))
        });
        let invalid_grammar = grep_invalid_grammar(&scanned, command, invalid_attached_value);
        // The effect parser deliberately retains a boundary for a long flag
        // it does not model. The GNU case reset nevertheless has known arity
        // and can be read for this fact without changing that boundary.
        let case_reset = |(index, name): &(u32, String)| {
            long_options.resolve(name) == Some("--no-ignore-case")
                && argv[*index as usize]
                    .as_literal()
                    .is_some_and(|word| !word.contains('='))
        };
        if !invalid_grammar && rejected.is_empty() && scanned.unknown_flags.iter().all(case_reset) {
            use crate::locale_match::{
                LocaleCategory, bracket_locale_categories, locale_option_position,
                omitted_locale_options, record_invocation_locale_match,
            };
            let reset = scanned
                .unknown_flags
                .iter()
                .map(|(index, _)| locale_option_position(builder, ctx, *index))
                .chain(
                    omitted_locale_options(builder, ctx)
                        .into_iter()
                        .filter(|(_, word)| long_options.resolve(word) == Some("--no-ignore-case"))
                        .map(|(index, _)| index),
                )
                .max();
            if let Some(flag) = scanned
                .flags
                .iter()
                .rev()
                .find(|flag| matches!(flag.name, "-i" | "-y" | "--ignore-case"))
                && reset
                    .is_none_or(|reset| locale_option_position(builder, ctx, flag.index) > reset)
            {
                record_invocation_locale_match(
                    builder,
                    ctx,
                    model_node,
                    flag.index,
                    "grep_ignore_case",
                    LocaleCategory::CharacterType,
                );
            }
            if !scanned.has(&["-F", "--fixed-strings"]) && command != Some("fgrep") {
                let mut patterns = scanned.values_of(&["-e", "--regexp"]);
                if patterns.is_empty() && !scanned.has(&["-f", "--file"]) {
                    patterns.extend(
                        scanned
                            .operands
                            .first()
                            .map(|(index, word)| (*index, *word)),
                    );
                }
                for (index, pattern) in patterns {
                    if let Some(pattern) = pattern.as_literal() {
                        for category in bracket_locale_categories(pattern) {
                            record_invocation_locale_match(
                                builder,
                                ctx,
                                model_node,
                                index,
                                category.bracket_match_kind(),
                                category,
                            );
                        }
                    }
                }
            }
        }
        let reviewed_options = optional_context.is_empty()
            && grep_reviewed_options(&scanned, command, invalid_attached_value);
        let uncertain_inputs = !scanned.unknown_flags.is_empty() || !optional_context.is_empty();
        let has_pattern_flag = scanned.has(&["-e", "--regexp", "-f", "--file"]);
        // An unknown option can consume the apparent pattern, making the
        // next operand the pattern instead. Retain every possible file read
        // as a may-effect, with the option boundary, rather than losing it.
        let mut inputs = if has_pattern_flag || uncertain_inputs {
            scanned.operands.clone()
        } else {
            scanned.operands.get(1..).unwrap_or_default().to_vec()
        };
        let output_mode = if scanned.has(&["-q", "--quiet", "--silent"]) {
            "quiet"
        } else if scanned.has(&["-l", "--files-with-matches", "-L", "--files-without-match"]) {
            "filenames"
        } else if scanned.has(&["-c", "--count"]) {
            "count"
        } else {
            "content"
        };
        let exact_arguments = rejected.is_empty()
            && !implementation_unestablished
            && reviewed_options
            && ctx.argv.iter().enumerate().all(|(index, word)| {
                word.as_literal().is_some()
                    || inputs.iter().any(|(input, _)| *input == index as u32)
                        && crate::models::registry::reviewed_read_operand(
                            word,
                            index as u32,
                            scanned.dashdash,
                        )
            });
        let mut filter_attributes = attrs(&[("content_filter", true)]);
        let mut input_attributes = attrs(&[("recursive", recursive), ("content_filter", true)]);
        // GNU `-R` opens what every link below an operand leads to, where
        // `-r` follows only the links named on the command line. BSD grep's
        // `-R` follows none without `-S`; nothing here tells the two apart,
        // so `-R` is read as following on every host.
        if scanned.has(&["-R", "--dereference-recursive"]) {
            input_attributes.insert(
                "follow_links".into(),
                effinterp_proto::AttrValue::Bool(true),
            );
        }
        input_attributes.insert(
            "input_role".into(),
            effinterp_proto::AttrValue::String("content".into()),
        );
        input_attributes.insert(
            "output_mode".into(),
            effinterp_proto::AttrValue::String(output_mode.into()),
        );
        // Which files a recursive search opens by base name: its --include and
        // --exclude globs in the order given. An --exclude-from file adds
        // globs this model does not read, so nothing is stated beside one.
        if recursive && !uncertain_inputs && !scanned.has(&["--exclude-from"]) {
            let globs = scanned
                .flags
                .iter()
                .filter_map(|flag| match flag.name {
                    "--include" => Some(("include", &flag.value)),
                    "--exclude" => Some(("exclude", &flag.value)),
                    _ => None,
                })
                .map(|(role, glob)| {
                    let glob = glob.as_ref()?.as_literal()?;
                    Some(effinterp_proto::AttrValue::String(format!("{role}:{glob}")))
                })
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default();
            if !globs.is_empty() {
                input_attributes.insert(
                    "file_name_globs".into(),
                    effinterp_proto::AttrValue::List(globs),
                );
            }
        }
        let patterns = scanned.values_of(&["-e", "--regexp"]);
        let query = if !patterns.is_empty() {
            Some(
                patterns
                    .iter()
                    .map(|(_, word)| word.render_raw())
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        } else if !has_pattern_flag {
            scanned.operands.first().map(|(_, word)| word.render_raw())
        } else {
            None
        };
        if let Some(query) = query {
            input_attributes.insert("query".into(), effinterp_proto::AttrValue::String(query));
        }
        // Unreviewed option semantics reduce coverage and flow assurance,
        // never the purpose of the file reads the parsed invocation retains.
        if !invalid_grammar || uncertain_inputs || invalid_attached_value {
            filter_attributes.extend(program_input_attrs());
            input_attributes.extend(program_input_attrs());
        }

        filter_attributes.insert(
            "input_role".into(),
            effinterp_proto::AttrValue::String("pattern".into()),
        );
        for (index, file) in scanned.values_of(&["-f", "--file"]) {
            if matches!(file.as_literal(), Some("" | "-")) {
                continue;
            }
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                file,
                "filesystem.read",
                filter_attributes.clone(),
            );
        }
        filter_attributes.insert(
            "input_role".into(),
            effinterp_proto::AttrValue::String("exclude".into()),
        );
        for (index, file) in scanned.values_of(&["--exclude-from"]) {
            if matches!(file.as_literal(), Some("" | "-")) {
                continue;
            }
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                file,
                "filesystem.read",
                filter_attributes.clone(),
            );
        }

        if invalid_grammar {
            builder.argument_rejection(model_node, "grep may reject these arguments");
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
                    detail: Some("grep pattern, flag-value, or matcher grammar is invalid".into()),
                },
                CoverageLevel::Partial,
            );
        } else if scanned.unknown_flags.is_empty() && !reviewed_options {
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::MODEL_COVERAGE,
                    class: BoundaryClass::Unmodeled,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("filesystem")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some("grep option semantics or values are not fully modeled".into()),
                },
                CoverageLevel::Partial,
            );
        }

        // A recursive search reads a file below an operand when the last
        // --include or --exclude glob matching its base name is an --include,
        // or when none matches and the first of them is not an --include.
        // Only hidden names are narrowed: `*` keeps every visible name. A
        // file no glob matches is read only when the first glob excludes, so
        // the hidden names read are those the literal hidden names and
        // `.name*` prefixes excluded leave, plus those an --include matches;
        // other exclude globs only exclude more, so leaving them out keeps the
        // selection complete. `-R` follows every link below the operand, and
        // a visible link can name an excluded file, so only `-r`, which
        // follows command-line links alone, narrows. An --exclude-from file's
        // globs join the same ordered list and are unknown here, so one
        // before the first --include may supply the first glob; the globs it
        // adds only exclude more, so literal excludes stay excluded.
        let narrow =
            recursive && !uncertain_inputs && !scanned.has(&["-R", "--dereference-recursive"]);
        let excluded_name_globs = if narrow {
            let includes_first = scanned
                .flags
                .iter()
                .find(|flag| matches!(flag.name, "--include" | "--exclude" | "--exclude-from"))
                .is_some_and(|flag| flag.name == "--include");
            let mut globs = if includes_first {
                vec!["*".to_owned()]
            } else {
                let mut names = std::collections::BTreeSet::new();
                let mut prefixes = std::collections::BTreeSet::new();
                for (_, word) in scanned.values_of(&["--exclude"]) {
                    let Some(glob) = word.as_literal().filter(|glob| glob.starts_with('.')) else {
                        continue;
                    };
                    let prefix = glob.strip_suffix('*').unwrap_or(glob);
                    if prefix.contains(['*', '?', '[', '\\', '/']) {
                        continue;
                    }
                    if prefix.len() < glob.len() {
                        prefixes.insert(prefix);
                    } else {
                        names.insert(prefix);
                    }
                }
                basename_complement(&names, &prefixes)
            };
            // An include this model cannot spell as base-name globs keeps the
            // whole tree.
            let included = scanned
                .values_of(&["--include"])
                .into_iter()
                .map(|(_, word)| crate::models::find::find_name_globs(word.as_literal()?, false))
                .collect::<Option<Vec<_>>>();
            match included {
                Some(included) if !globs.is_empty() => {
                    for glob in included.into_iter().flatten() {
                        if glob.starts_with('.') && !globs.contains(&glob) {
                            globs.push(glob);
                        }
                    }
                    if globs.len() > MAX_BASENAME_COMPLEMENT_GLOBS {
                        globs.clear();
                    }
                    globs
                }
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };

        use crate::flow::{BindEnd, FlowStage, PortBinding};
        use effinterp_proto::{CausalAssurance, Port};
        let mut content_reads = Vec::new();
        // A recursive search that names no file searches the working directory.
        let working_directory = Word::literal(".");
        // When options can consume every candidate except the pattern, the
        // recursive search may still default to the working directory.
        if recursive
            && (inputs.is_empty() && !invalid_grammar
                || uncertain_inputs
                    && inputs.len()
                        <= scanned.unknown_flags.len()
                            + optional_context.len()
                            + usize::from(!has_pattern_flag))
        {
            inputs.push((0, &working_directory));
        }
        for (index, operand) in &inputs {
            if operand.as_literal() == Some("-") {
                continue;
            }
            // Only a literal operand without `..` keeps its resolved spelling,
            // so its tree is the one the narrowed selection names.
            let subtree = operand
                .as_literal()
                .filter(|text| {
                    !excluded_name_globs.is_empty() && !text.split('/').any(|part| part == "..")
                })
                .and_then(|_| match ctx.resolve_fs_word(operand) {
                    ResourceExpr::Concrete {
                        identity: effinterp_proto::ResourceIdentity::FsPath { path },
                    } => Some(path),
                    _ => None,
                });
            let mut operand_attributes = input_attributes.clone();
            if subtree.is_some() {
                operand_attributes
                    .insert("recursive".into(), effinterp_proto::AttrValue::Bool(false));
            }
            let Some(read) = operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                operand,
                "filesystem.read",
                operand_attributes,
            ) else {
                continue;
            };
            content_reads.push(read);
            let Some(root) = subtree else {
                continue;
            };
            let root = crate::paths::escape_fs_glob_path(root.trim_end_matches('/'));
            let provenance = builder
                .effect_provenance(read as usize)
                .unwrap_or_default()
                .to_vec();
            for name_glob in &excluded_name_globs {
                if let Some(descendants) = builder.effect(effinterp_proto::Effect {
                    request_assurance: effinterp_proto::RequestAssurance::Conservative,
                    id: Default::default(),
                    operation: effinterp_proto::Operation::new("filesystem.read"),
                    resource: ResourceExpr::Pattern {
                        pattern: effinterp_proto::ResourcePattern::FsPath {
                            glob: format!("{root}/**/{name_glob}"),
                            narrowing: Default::default(),
                        },
                    },
                    attributes: input_attributes.clone(),
                    modality: effinterp_proto::Modality::May,
                    realm: effinterp_proto::ExecutionRealm::Host,
                    condition: None,
                    execution: effinterp_proto::ExecutionNodeRef(0),
                    provenance: provenance.clone(),
                }) {
                    content_reads.push(descendants);
                }
            }
        }
        if output_mode == "content" && !invalid_grammar && !uncertain_inputs {
            let assurance = if exact_arguments {
                CausalAssurance::Exact
            } else {
                CausalAssurance::Conservative
            };
            let mut bindings = content_reads
                .iter()
                .map(|read| PortBinding {
                    assurance,
                    from: BindEnd::Effect(*read),
                    to: BindEnd::Port(Port::Stdout),
                })
                .collect::<Vec<_>>();
            let control_stdin = scanned
                .values_of(&["-f", "--file", "--exclude-from"])
                .iter()
                .any(|(_, word)| word.as_literal() == Some("-"));
            if operands_read_stdin(&inputs) && !control_stdin && (!recursive || !inputs.is_empty())
            {
                bindings.push(PortBinding {
                    assurance,
                    from: BindEnd::Port(Port::Stdin),
                    to: BindEnd::Port(Port::Stdout),
                });
            }
            if !bindings.is_empty() {
                builder.flow_stage(FlowStage {
                    execution: Some(builder.current_execution()),
                    effects: content_reads,
                    bindings,
                    provenance: vec![model_node],
                });
            }
        }
        fs_full_no_spawn(builder);
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem"],
            &scanned.unknown_flags,
        );
    }
}

/// Past this many base-name globs a search keeps its whole tree rather than
/// spend the plan's effect budget on one selection.
const MAX_BASENAME_COMPLEMENT_GLOBS: usize = 32;

/// Base-name globs that together select every name except the hidden names in
/// `names` and the hidden names starting with one of `prefixes`, or none when
/// there is nothing to exclude or the selection would need too many.
///
/// A path glob's wildcards never match a leading dot, so `*` selects every
/// name that is not hidden, and hidden names are reached only through a
/// literal leading `.`. Walk the prefixes of the excluded names below that
/// dot. Each contributes the names that leave it at a character no excluded
/// name continues with, and itself when it is not excluded. Keeping `*` whole
/// keeps the selection spanning the tree, which the bridge credits as
/// selecting the tree's project, home or root.
fn basename_complement(
    names: &std::collections::BTreeSet<&str>,
    prefixes: &std::collections::BTreeSet<&str>,
) -> Vec<String> {
    // An excluded prefix already excludes every name that extends it.
    let covered = |name: &str| prefixes.iter().any(|prefix| name.starts_with(prefix));
    let names = names
        .iter()
        .copied()
        .filter(|name| !covered(name))
        .collect::<std::collections::BTreeSet<_>>();
    let prefixed = prefixes
        .iter()
        .copied()
        .filter(|prefix| {
            !prefixes
                .iter()
                .any(|other| other != prefix && prefix.starts_with(other))
        })
        .collect::<std::collections::BTreeSet<_>>();
    let excluded = names
        .union(&prefixed)
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if excluded.is_empty() {
        return Vec::new();
    }
    let prefixes = excluded
        .iter()
        .flat_map(|name| name.char_indices().map(|(end, _)| &name[..end]))
        .collect::<std::collections::BTreeSet<_>>();
    let mut globs = Vec::new();
    for prefix in &prefixes {
        let prefix = *prefix;
        if prefix.is_empty() {
            globs.push("*".to_owned());
            continue;
        }
        let continuations = excluded
            .iter()
            .filter_map(|name| name.strip_prefix(prefix)?.chars().next())
            .collect::<std::collections::BTreeSet<_>>();
        let escaped = crate::paths::escape_fs_glob_path(prefix);
        let class = continuations
            .iter()
            .map(|c| {
                if matches!(c, ']' | '\\' | '-' | '!' | '^') {
                    format!("\\{c}")
                } else {
                    c.to_string()
                }
            })
            .collect::<String>();
        globs.push(format!("{escaped}[!{class}]*"));
        if !matches!(prefix, "." | "..") && !excluded.contains(prefix) {
            globs.push(escaped);
        }
    }
    // A name no other excluded name extends still has its longer names; an
    // excluded prefix has none.
    for name in names.iter().filter(|name| !prefixes.contains(*name)) {
        globs.push(format!("{}?*", crate::paths::escape_fs_glob_path(name)));
    }
    if globs.len() > MAX_BASENAME_COMPLEMENT_GLOBS {
        return Vec::new();
    }
    globs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basename_complement_selects_exactly_the_names_left_unexcluded() {
        let excluded = [".env", ".env.local", ".a]-!^\\b"]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let prefixes = [".env.l", ".cache"]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let globs = basename_complement(&excluded, &prefixes);
        for name in [
            "x",
            "xy",
            "y",
            ".x",
            ".env",
            ".en",
            ".e",
            ".env.local",
            ".env.lo",
            ".env.",
            ".env.local.bak",
            ".envrc",
            ".git",
            "env",
            ".a]-!^\\b",
            ".a]-!^\\",
            ".a]-!^\\bc",
            ".cache",
            ".cached",
            ".cach",
        ] {
            let path = format!("/r/sub/{name}");
            let selected = globs.iter().any(|glob| {
                effinterp_proto::glob_match(&format!("/r/**/{glob}"), &path) == Ok(true)
            });
            let unexcluded =
                !excluded.contains(name) && !prefixes.iter().any(|prefix| name.starts_with(prefix));
            assert_eq!(selected, unexcluded, "{name} under {globs:?}");
        }
        let every_hidden = ["."].into_iter().collect();
        assert_eq!(
            basename_complement(&Default::default(), &every_hidden),
            ["*"]
        );
    }
}
