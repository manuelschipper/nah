use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, CoverageLevel, Domain, ProvenanceRef,
    ResourceExpr, ResourceIdentity,
};

use super::{ZipAndGzip, bind_file_read_to_write};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, basename, scan_with_prefix_table, scan_with_value_indices};
use crate::models::common::{
    arg_effect, operand_effect, program_input_attrs, program_output_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::stream_decode::unpacked_from_files_attr;
use crate::word::{Word, WordPart};

impl ZipAndGzip {
    /// Gzip transforms use suffix rules to derive output names only when
    /// `GZIP` cannot change the input or output identities.
    pub(super) fn plan_gzip_transform(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        _gunzip: bool,
    ) {
        arg_effect(
            builder,
            ctx,
            model_node,
            0,
            "environment.read",
            ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable {
                    name: "GZIP".into(),
                },
            },
            Default::default(),
        );
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
        let args = gzip_invocation(ctx.argv, ctx.utility_dialect(builder));
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem", "process"],
            &args.unknown,
        );
        if args.informational {
            return;
        }
        if !args.unknown.is_empty() {
            builder.argument_rejection(model_node, "gzip may reject these arguments");
        }
        if args.unsupported {
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    class: BoundaryClass::Unsupported,
                    scope: effinterp_proto::BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("filesystem"), Domain::new("process")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some("gzip lzw output is unsupported".into()),
                },
                CoverageLevel::Partial,
            );
            return;
        }
        let suffix_valid = args.suffix.as_literal().is_some_and(|suffix| {
            !suffix.is_empty() && suffix.len() <= 30 && !suffix.contains('/')
        });
        if !suffix_valid {
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    class: BoundaryClass::Unsupported,
                    scope: effinterp_proto::BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("filesystem"), Domain::new("process")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some("gzip suffix is not a supported literal suffix".into()),
                },
                CoverageLevel::Partial,
            );
            return;
        }
        if !gzip_environment_preserves_endpoints(ctx) {
            for (index, file) in &args.operands {
                if file.as_literal() != Some("-") {
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        file,
                        "filesystem.read",
                        Default::default(),
                    );
                }
            }
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::MODEL_COVERAGE,
                    class: BoundaryClass::Unresolved,
                    scope: effinterp_proto::BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("filesystem"), Domain::new("process")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some("GZIP may change gzip processing or output identity".into()),
                },
                CoverageLevel::Partial,
            );
            return;
        }
        if args.recursive {
            for (index, file) in &args.operands {
                if file.as_literal() == Some("-") {
                    continue;
                }
                let mut attributes = program_input_attrs();
                attributes.insert("recursive".into(), AttrValue::Bool(true));
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    file,
                    "filesystem.read",
                    attributes,
                );
            }
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::MODEL_COVERAGE,
                    class: BoundaryClass::Unmodeled,
                    scope: effinterp_proto::BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("filesystem")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(
                        "gzip recursive output identities depend on discovered file kinds".into(),
                    ),
                },
                CoverageLevel::Partial,
            );
            return;
        }
        let stream_output = args.stdout
            || args.operands.is_empty()
            || args
                .operands
                .iter()
                .any(|(_, operand)| operand.as_literal() == Some("-"));
        let mut stream_reads = Vec::new();
        let mut stream_exact = args.exact_options
            && args.operands.len() <= 1
            && ctx.argv.iter().all(|word| word.as_literal().is_some())
            && builder.execution_is_exact(builder.current_execution());
        for (index, file) in &args.operands {
            if file.as_literal() == Some("-") {
                continue;
            }
            let derived = gzip_derived_output(file, &args.suffix, args.decompress, args.force);
            if args.list || args.test || args.stdout {
                let possible_read = !args.decompress
                    || !matches!(
                        &derived,
                        GzipDerivedOutput::Unresolved {
                            operand_may_transform: false
                        }
                    );
                if possible_read {
                    let read = operand_effect(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        file,
                        "filesystem.read",
                        program_input_attrs(),
                    );
                    if args.stdout
                        && let Some(read) = read
                    {
                        stream_reads.push(read);
                    }
                }
                if args.decompress && matches!(&derived, GzipDerivedOutput::Unresolved { .. }) {
                    stream_exact = false;
                    builder.boundary_with_coverage(
                        Boundary {
                            reason: BoundaryReason::MODEL_COVERAGE,
                            class: BoundaryClass::Unresolved,
                            scope: effinterp_proto::BoundaryScope::Invocation,
                            affected_resource: None,
                            callee: None,
                            domains: vec![Domain::new("filesystem")],
                            provenance: vec![model_node],
                            limit: None,
                            detail: Some(
                                "gzip may select an input by appending a compressed suffix".into(),
                            ),
                        },
                        CoverageLevel::Partial,
                    );
                }
                continue;
            }
            if args.decompress && args.restore_name {
                let possible_read = !matches!(
                    derived,
                    GzipDerivedOutput::Unresolved {
                        operand_may_transform: false
                    }
                );
                if possible_read {
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        file,
                        "filesystem.read",
                        program_input_attrs(),
                    );
                    if !args.keep {
                        operand_effect(
                            builder,
                            ctx,
                            model_node,
                            *index,
                            file,
                            "filesystem.delete",
                            Default::default(),
                        );
                    }
                }
                builder.boundary_with_coverage(
                    Boundary {
                        reason: BoundaryReason::MODEL_COVERAGE,
                        class: BoundaryClass::Unresolved,
                        scope: effinterp_proto::BoundaryScope::Invocation,
                        affected_resource: None,
                        callee: None,
                        domains: vec![Domain::new("filesystem")],
                        provenance: vec![model_node],
                        limit: None,
                        detail: Some(
                            "gzip may restore the output basename from the compressed header"
                                .into(),
                        ),
                    },
                    CoverageLevel::Partial,
                );
                continue;
            }
            let output = match derived {
                GzipDerivedOutput::Derived(output) => output,
                GzipDerivedOutput::Unchanged => continue,
                GzipDerivedOutput::Unresolved {
                    operand_may_transform,
                } => {
                    if operand_may_transform {
                        operand_effect(
                            builder,
                            ctx,
                            model_node,
                            *index,
                            file,
                            "filesystem.read",
                            program_input_attrs(),
                        );
                        if !args.keep {
                            operand_effect(
                                builder,
                                ctx,
                                model_node,
                                *index,
                                file,
                                "filesystem.delete",
                                Default::default(),
                            );
                        }
                    }
                    builder.boundary_with_coverage(
                        Boundary {
                            reason: BoundaryReason::MODEL_COVERAGE,
                            class: BoundaryClass::Unresolved,
                            scope: effinterp_proto::BoundaryScope::Invocation,
                            affected_resource: None,
                            callee: None,
                            domains: vec![Domain::new("filesystem")],
                            provenance: vec![model_node],
                            limit: None,
                            detail: Some(
                                if args.decompress {
                                    "gzip input or derived output name is not statically recoverable"
                                } else {
                                    "gzip derived output name is not statically recoverable"
                                }
                                .into(),
                            ),
                        },
                        CoverageLevel::Partial,
                    );
                    continue;
                }
            };
            let read = operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                file,
                "filesystem.read",
                program_input_attrs(),
            );
            let write = operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                &output,
                "filesystem.write",
                program_output_attrs(),
            );
            if let (Some(read), Some(write)) = (read, write) {
                bind_file_read_to_write(
                    builder,
                    model_node,
                    read,
                    write,
                    args.operands.len() == 1
                        && args.exact_options
                        && file.as_literal().is_some()
                        && builder.execution_is_exact(builder.current_execution()),
                );
            }
            if !args.keep {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    file,
                    "filesystem.delete",
                    Default::default(),
                );
            }
        }
        // Every input feeds the one stream it writes, as the other stream
        // decoders state theirs: each named file and, for none or `-`, stdin.
        if stream_output && !args.list && !args.test {
            use crate::flow::{BindEnd, FlowStage, PortBinding};
            use effinterp_proto::{CausalAssurance, Port};

            let assurance = if stream_exact {
                CausalAssurance::Exact
            } else {
                CausalAssurance::Conservative
            };
            // Nah types decompression as decoding. Compression keeps its direct
            // byte dependency without adding an untranslatable semantic effect.
            let transform = if args.decompress {
                let mut attributes = std::collections::BTreeMap::from([(
                    "transform".into(),
                    AttrValue::String("decode".into()),
                )]);
                attributes.extend(
                    unpacked_from_files_attr(
                        builder,
                        ctx,
                        args.operands.iter().map(|(_, file)| file),
                    )
                    .map(|(name, value)| (name.into(), AttrValue::String(value.into()))),
                );
                builder.effect(effinterp_proto::Effect {
                    request_assurance: effinterp_proto::RequestAssurance::Exact,
                    id: Default::default(),
                    operation: effinterp_proto::Operation::new("process.stream_transform"),
                    resource: crate::models::common::code_execution_resource(ctx),
                    attributes,
                    modality: effinterp_proto::Modality::May,
                    realm: effinterp_proto::ExecutionRealm::Host,
                    condition: None,
                    execution: effinterp_proto::ExecutionNodeRef(0),
                    provenance: vec![model_node],
                })
            } else {
                None
            };
            let mut effects = stream_reads.clone();
            let mut bindings = stream_reads
                .iter()
                .map(|read| PortBinding {
                    assurance,
                    from: BindEnd::Effect(*read),
                    to: BindEnd::Port(Port::Stdout),
                })
                .collect::<Vec<_>>();
            if let Some(transform) = transform {
                effects.push(transform);
                bindings.extend(stream_reads.iter().map(|read| PortBinding {
                    assurance,
                    from: BindEnd::Effect(*read),
                    to: BindEnd::Effect(transform),
                }));
                bindings.push(PortBinding {
                    assurance,
                    from: BindEnd::Effect(transform),
                    to: BindEnd::Port(Port::Stdout),
                });
            }
            if args.operands.is_empty()
                || args
                    .operands
                    .iter()
                    .any(|(_, operand)| operand.as_literal() == Some("-"))
            {
                bindings.push(PortBinding {
                    assurance,
                    from: BindEnd::Port(Port::Stdin),
                    to: BindEnd::Port(Port::Stdout),
                });
                if let Some(transform) = transform {
                    bindings.push(PortBinding {
                        assurance,
                        from: BindEnd::Port(Port::Stdin),
                        to: BindEnd::Effect(transform),
                    });
                }
            }
            if !bindings.is_empty() {
                builder.flow_stage(FlowStage {
                    execution: Some(builder.current_execution()),
                    effects,
                    bindings,
                    provenance: vec![model_node],
                });
            }
        }
    }
}

const APPLE_GZIP_LONG_OPTIONS: &[&str] = &[
    "--ascii",
    "--to-stdout",
    "--stdout",
    "--decompress",
    "--uncompress",
    "--force",
    "--help",
    "--list",
    "--license",
    "--no-name",
    "--name",
    "--quiet",
    "--silent",
    "--recursive",
    "--suffix",
    "--test",
    "--no-time",
    "--verbose",
    "--version",
    "--fast",
    "--best",
    "--lzw",
    "--bits",
];

const GZIP_VALUE_FLAGS: &[&str] = &["-S", "--suffix", "-b", "--bits"];
const GZIP_KNOWN_FLAGS: &[&str] = &[
    "-a",
    "--ascii",
    "-c",
    "--stdout",
    "--to-stdout",
    "-d",
    "--decompress",
    "--uncompress",
    "-f",
    "--force",
    "-h",
    "-H",
    "-?",
    "--help",
    "-k",
    "--keep",
    "-l",
    "--list",
    "-L",
    "--license",
    "-m",
    "-M",
    "-n",
    "--no-name",
    "-N",
    "--name",
    "-q",
    "--quiet",
    "--silent",
    "-r",
    "--recursive",
    "--rsyncable",
    "--synchronous",
    "-t",
    "--test",
    "-v",
    "--verbose",
    "-V",
    "--version",
    "-Z",
    "--lzw",
    "-1",
    "--fast",
    "-2",
    "-3",
    "-4",
    "-5",
    "-6",
    "-7",
    "-8",
    "-9",
    "--best",
];
const GZIP_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: GZIP_VALUE_FLAGS,
    known_flags: GZIP_KNOWN_FLAGS,
};

struct GzipInvocation {
    operands: Vec<(u32, Word)>,
    unknown: Vec<(u32, String)>,
    suffix: Word,
    stdout: bool,
    decompress: bool,
    force: bool,
    keep: bool,
    recursive: bool,
    list: bool,
    test: bool,
    informational: bool,
    unsupported: bool,
    restore_name: bool,
    exact_options: bool,
}

fn gzip_invocation(argv: &[Word], dialect: effinterp_proto::OsDialect) -> GzipInvocation {
    let scanned = if dialect == effinterp_proto::OsDialect::Macos {
        scan_with_prefix_table(argv, &GZIP_SPEC, true, APPLE_GZIP_LONG_OPTIONS)
    } else {
        scan_with_value_indices(argv, &GZIP_SPEC, true)
    };
    let mut unknown = scanned.unknown_flags.clone();
    for flag in &scanned.flags {
        let word = &argv[flag.index as usize];
        if GZIP_KNOWN_FLAGS.contains(&flag.name)
            && word
                .as_literal()
                .is_some_and(|text| text.starts_with("--") && text.contains('='))
        {
            unknown.push((flag.index, word.render_raw()));
        }
    }
    if scanned
        .flags
        .iter()
        .any(|flag| matches!(flag.name, "-S" | "--suffix") && flag.value.is_none())
    {
        unknown.push((0, "missing gzip suffix".into()));
    }

    let suffix = scanned
        .value_of(&["-S", "--suffix"])
        .cloned()
        .unwrap_or_else(|| Word::literal(".gz"));
    let suffix_valid = suffix
        .as_literal()
        .is_some_and(|suffix| !suffix.is_empty() && suffix.len() <= 30 && !suffix.contains('/'));
    let name = argv.first().and_then(Word::as_literal).map(basename);
    // `zcat` and `gzcat` are gzip's `-dc` spellings.
    let cat = matches!(name, Some("zcat" | "gzcat"));
    let stdout = cat || scanned.has(&["-c", "--stdout", "--to-stdout"]);
    let decompress =
        cat || name == Some("gunzip") || scanned.has(&["-d", "--decompress", "--uncompress"]);
    let force = scanned.has(&["-f", "--force"]);
    let keep = scanned.has(&["-k", "--keep"]);
    let recursive = scanned.has(&["-r", "--recursive"]);
    let list = scanned.has(&["-l", "--list"]);
    let test = scanned.has(&["-t", "--test"]);
    let informational = scanned.informational(argv)
        || scanned.has(&["-h", "-H", "-?", "-L", "-V"])
        || scanned.flags.iter().any(|flag| {
            flag.name == "--license" && !unknown.iter().any(|(index, _)| *index == flag.index)
        });
    let unsupported = scanned.has(&["-Z", "--lzw"]);
    let restore_name = scanned
        .flags
        .iter()
        .filter(|flag| matches!(flag.name, "-n" | "--no-name" | "-N" | "--name"))
        .next_back()
        .is_some_and(|flag| matches!(flag.name, "-N" | "--name"));
    let exact_options = unknown.is_empty() && suffix_valid && !scanned.has(&["-b", "--bits"]);

    GzipInvocation {
        operands: scanned
            .operands
            .into_iter()
            .map(|(index, word)| (index, word.clone()))
            .collect(),
        suffix,
        stdout,
        decompress,
        force,
        keep,
        recursive,
        list,
        test,
        informational,
        unsupported,
        restore_name,
        exact_options,
        unknown,
    }
}

fn gzip_known_suffix<'a>(name: &str, suffix: &'a str) -> Option<&'a str> {
    let lower = name.to_ascii_lowercase();
    let suffix_lower = suffix.to_ascii_lowercase();
    let builtins = [".gz", ".z", ".taz", ".tgz", "-gz", "-z", "_z"];
    let custom_after_builtins = builtins
        .iter()
        .any(|builtin| builtin.len() > suffix.len() && builtin.ends_with(&suffix_lower));
    let mut candidates = Vec::with_capacity(builtins.len() + 1);
    if !custom_after_builtins {
        candidates.push(suffix);
    }
    candidates.extend(builtins);
    if custom_after_builtins {
        candidates.push(suffix);
    }
    candidates.into_iter().find(|candidate| {
        let candidate = candidate.to_ascii_lowercase();
        lower.len() > candidate.len()
            && lower.ends_with(&candidate)
            && lower.as_bytes()[lower.len() - candidate.len() - 1] != b'/'
    })
}

enum GzipDerivedOutput {
    Derived(Word),
    Unchanged,
    Unresolved { operand_may_transform: bool },
}

fn gzip_tail_could_complete_suffix(tail: &str, suffix: &str) -> bool {
    let tail = tail.to_ascii_lowercase();
    [suffix, ".gz", ".z", ".taz", ".tgz", "-gz", "-z", "_z"]
        .into_iter()
        .any(|candidate| candidate.to_ascii_lowercase().ends_with(&tail))
}

fn gzip_glob_literal_tail(pattern: &str) -> Option<&str> {
    let bytes = pattern.as_bytes();
    let mut tail = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index == bytes.len() {
                    return None;
                }
            }
            b'*' | b'?' | b'[' | b']' => tail = index + 1,
            _ => {}
        }
        index += 1;
    }
    let tail = &pattern[tail..];
    (!tail.is_empty() && !tail.contains('\\')).then_some(tail)
}

fn gzip_append_suffix(input: &Word, suffix: &str) -> Word {
    let mut parts = input.parts.clone();
    match parts.last_mut() {
        Some(WordPart::Literal(tail) | WordPart::Glob(tail)) => tail.push_str(suffix),
        _ => parts.push(WordPart::Literal(suffix.to_string())),
    }
    Word::new(parts)
}

fn gzip_replace_suffix(input: &Word, matched: &str) -> Word {
    let mut parts = input.parts.clone();
    let replacement =
        if matched.eq_ignore_ascii_case(".tgz") || matched.eq_ignore_ascii_case(".taz") {
            ".tar"
        } else {
            ""
        };
    match parts.last_mut() {
        Some(WordPart::Literal(tail) | WordPart::Glob(tail)) => {
            tail.truncate(tail.len() - matched.len());
            tail.push_str(replacement);
        }
        _ => unreachable!("matched suffix requires a textual tail"),
    }
    Word::new(parts)
}

fn gzip_derived_output(
    input: &Word,
    suffix: &Word,
    decompress: bool,
    force: bool,
) -> GzipDerivedOutput {
    let Some(suffix_literal) = suffix.as_literal() else {
        return GzipDerivedOutput::Unresolved {
            operand_may_transform: false,
        };
    };
    if let Some(input_literal) = input.as_literal() {
        if decompress {
            let Some(matched) = gzip_known_suffix(input_literal, suffix_literal) else {
                return GzipDerivedOutput::Unresolved {
                    operand_may_transform: false,
                };
            };
            let prefix = &input_literal[..input_literal.len() - matched.len()];
            return GzipDerivedOutput::Derived(Word::literal(
                if matched.eq_ignore_ascii_case(".tgz") || matched.eq_ignore_ascii_case(".taz") {
                    format!("{prefix}.tar")
                } else {
                    prefix.to_string()
                },
            ));
        }
        if !force && gzip_known_suffix(input_literal, suffix_literal).is_some() {
            return GzipDerivedOutput::Unchanged;
        }
        return GzipDerivedOutput::Derived(Word::literal(format!(
            "{input_literal}{suffix_literal}"
        )));
    }
    if let [WordPart::Union(alternatives)] = input.parts.as_slice() {
        let mut outputs = Vec::with_capacity(alternatives.len());
        let mut unchanged = 0;
        for alternative in alternatives {
            match gzip_derived_output(alternative, suffix, decompress, force) {
                GzipDerivedOutput::Derived(output) => outputs.push(output),
                GzipDerivedOutput::Unchanged => unchanged += 1,
                GzipDerivedOutput::Unresolved { .. } => {
                    return GzipDerivedOutput::Unresolved {
                        operand_may_transform: false,
                    };
                }
            }
        }
        if unchanged == alternatives.len() {
            return GzipDerivedOutput::Unchanged;
        }
        if unchanged != 0 {
            return GzipDerivedOutput::Unresolved {
                operand_may_transform: false,
            };
        }
        return GzipDerivedOutput::Derived(Word::new(vec![WordPart::Union(outputs)]));
    }
    if !decompress && force {
        return GzipDerivedOutput::Derived(gzip_append_suffix(input, suffix_literal));
    }
    let (tail, glob_tail) = match input.parts.last() {
        Some(WordPart::Literal(tail)) => (tail.as_str(), false),
        Some(WordPart::Glob(pattern)) => {
            let Some(tail) = gzip_glob_literal_tail(pattern) else {
                return GzipDerivedOutput::Unresolved {
                    operand_may_transform: false,
                };
            };
            (tail, true)
        }
        _ => {
            return GzipDerivedOutput::Unresolved {
                operand_may_transform: true,
            };
        }
    };
    if let Some(matched) = gzip_known_suffix(tail, suffix_literal) {
        return if decompress {
            GzipDerivedOutput::Derived(gzip_replace_suffix(input, matched))
        } else {
            GzipDerivedOutput::Unchanged
        };
    }
    if gzip_tail_could_complete_suffix(tail, suffix_literal) {
        return GzipDerivedOutput::Unresolved {
            operand_may_transform: !glob_tail,
        };
    }
    if decompress {
        GzipDerivedOutput::Unresolved {
            operand_may_transform: false,
        }
    } else {
        GzipDerivedOutput::Derived(gzip_append_suffix(input, suffix_literal))
    }
}

fn gzip_environment_preserves_endpoints(ctx: &InvocationCtx) -> bool {
    let Some(value) = ctx.environment_value("GZIP") else {
        return true;
    };
    let ResourceExpr::Literal { value } = value else {
        return false;
    };
    value.split_ascii_whitespace().all(|option| {
        matches!(
            option,
            "-1" | "-2"
                | "-3"
                | "-4"
                | "-5"
                | "-6"
                | "-7"
                | "-8"
                | "-9"
                | "--fast"
                | "--best"
                | "--rsyncable"
                | "--synchronous"
        ) || option.starts_with('-')
            && option.len() > 2
            && option[1..].bytes().all(|byte| matches!(byte, b'1'..=b'9'))
    })
}
