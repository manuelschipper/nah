use effinterp_proto::{OsDialect, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, basename, scan, scan_options_first};
use crate::models::common::{
    filesystem_read_stdout_binding, fs_full_no_spawn, operand_effect, program_input_attrs,
    record_rejected_options, system_directory_program, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding, PrintedShape};
use crate::word::Word;

const TR_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &[],
    known_flags: &[
        "-c",
        "-C",
        "--complement",
        "-d",
        "--delete",
        "-s",
        "--squeeze-repeats",
        "-t",
        "--truncate-set1",
        "--help",
        "--version",
    ],
};

fn tr_stream(argv: &[Word]) -> bool {
    let scanned = scan(argv, &TR_SPEC);
    argv.iter().all(|word| word.as_literal().is_some())
        && scanned.unknown_flags.is_empty()
        && !scanned.has(&["--help", "--version"])
        && matches!(scanned.operands.len(), 1 | 2)
}

/// The model is chosen by basename, so `/usr/bin/rev` is rev too.
fn is_rev(argv: &[Word]) -> bool {
    argv.first().and_then(Word::as_literal).map(basename) == Some("rev")
}

fn rev_stream(argv: &[Word]) -> bool {
    argv.len() == 1 && is_rev(argv)
}

const REV_OPERANDS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[],
    known_flags: &[],
};

/// Commands with no effect outside their own output: string transforms
/// (`tr`/`rev` rewrite stdin, `basename`/`dirname` manipulate argument text),
/// terminal/system probes (`tput`, `uname`), and no-ops.
/// Their operands are never files, except the files `rev` reads and prints.
pub(super) struct InertUtilities;

impl CommandModel for InertUtilities {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "util/inert@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &[
            "tr", "rev", "tput", "uname", "sleep", "true", "false", "basename", "dirname",
        ]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        use crate::models::ModelBindingEnd;
        use effinterp_model_schema::EffectSelection;
        use effinterp_proto::{CausalAssurance, Port};

        let transform = ModelBindingEnd::Effect {
            operation: "process.stream_transform".into(),
            selection: EffectSelection::All,
        };
        if (crate::models::utility_name(argv, OsDialect::Unknown) == "tr" && tr_stream(argv))
            || rev_stream(argv)
        {
            let mut bindings = vec![ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: ModelBindingEnd::Port(Port::Stdin),
                to: ModelBindingEnd::Port(Port::Stdout),
            }];
            if deciphers(argv) {
                bindings.extend([
                    ModelCausalBinding {
                        assurance: CausalAssurance::Exact,
                        from: ModelBindingEnd::Port(Port::Stdin),
                        to: transform.clone(),
                    },
                    ModelCausalBinding {
                        assurance: CausalAssurance::Exact,
                        from: transform,
                        to: ModelBindingEnd::Port(Port::Stdout),
                    },
                ]);
            }
            bindings
        } else if is_rev(argv) && !scan_options_first(argv, &REV_OPERANDS).operands.is_empty() {
            vec![
                filesystem_read_stdout_binding(),
                ModelCausalBinding {
                    assurance: CausalAssurance::Conservative,
                    from: ModelBindingEnd::Effect {
                        operation: "filesystem.read".into(),
                        selection: EffectSelection::All,
                    },
                    to: transform.clone(),
                },
                ModelCausalBinding {
                    assurance: CausalAssurance::Conservative,
                    from: transform,
                    to: ModelBindingEnd::Port(Port::Stdout),
                },
            ]
        } else {
            Vec::new()
        }
    }

    /// `uname` alone or with one of `-m` or `-s` prints the machine or
    /// kernel name: one word with no `/`, such as `arm64` or `Darwin`. Other
    /// fields can hold spaces or `/` (`-v`, `-o`'s `GNU/Linux`; `-p` is the
    /// CPU model name on some Linux distributions), and macOS's `uname`
    /// rejects long options.
    fn printed_shape(&self, argv: &[Word]) -> Option<PrintedShape> {
        let options = argv[1..]
            .iter()
            .map(Word::as_literal)
            .collect::<Option<Vec<_>>>()?;
        (crate::models::utility_name(argv, OsDialect::Unknown) == "uname"
            && matches!(options.as_slice(), [] | ["-m" | "-s"]))
        .then_some(PrintedShape::Segment)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        // The call waits out a `sleep`, however the shell reached it, so what
        // runs after it may start long after the call.
        let utility = crate::models::utility_name(ctx.argv, ctx.os_dialect(builder));
        if utility == "sleep" {
            builder.set_waited(true);
        }
        if utility == "tr" && tr_stream(ctx.argv) {
            use crate::locale_match::{
                LocaleCategory, bracket_locale_categories, record_invocation_locale_match,
            };
            let scanned = scan(ctx.argv, &TR_SPEC);
            // tr's array notation is [:class:], without the outer regex bracket.
            if let Some((index, _)) = scanned.operands.iter().find(|(_, word)| {
                word.as_literal().is_some_and(|set| {
                    bracket_locale_categories(&format!("[{set}]"))
                        .contains(&LocaleCategory::CharacterType)
                })
            }) {
                record_invocation_locale_match(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    "tr_character_class",
                    LocaleCategory::CharacterType,
                );
            }
        }
        let mut decodes = deciphers(ctx.argv);
        if utility == "tr" && !tr_stream(ctx.argv) {
            let scanned = scan(ctx.argv, &TR_SPEC);
            let informational = scanned.has(&["--help", "--version"]);
            let mut unknown = scanned.unknown_flags;
            if unknown.is_empty() && !informational {
                unknown.push((0, "tr requires one or two literal sets".into()));
            }
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &["filesystem", "process"],
                &unknown,
            );
        } else if is_rev(ctx.argv) {
            let dialect = ctx.os_dialect(builder);
            let apple =
                dialect == OsDialect::Macos && system_directory_program(builder, &ctx.argv[0]);
            // Apple's getopt stops at the first file. With unresolved identity,
            // that reading includes the potentially dashed files GNU permutes.
            let mut scanned = if dialect != OsDialect::Linux
                || ctx.environment_value("POSIXLY_CORRECT").is_some()
            {
                scan_options_first(ctx.argv, &REV_OPERANDS)
            } else {
                scan(ctx.argv, &REV_OPERANDS)
            };
            let rejected = if apple {
                std::mem::take(&mut scanned.unknown_flags)
            } else {
                // These util-linux options are outside the effect model.
                scanned.take_rejected_long_options(ctx.argv, |name| {
                    ["--help", "--version", "--zero"]
                        .iter()
                        .any(|option| option.starts_with(name))
                })
            };
            record_rejected_options(builder, model_node, &rejected);
            for (index, operand) in &scanned.operands {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    operand,
                    "filesystem.read",
                    program_input_attrs(),
                );
            }
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &["filesystem", "process"],
                &scanned.unknown_flags,
            );
            decodes |= !scanned.operands.is_empty();
        }
        // Reversed or letter-substituted text is an encoding of the output:
        // Nah types undoing it as decoding, as it does base64.
        if decodes {
            builder.effect(effinterp_proto::Effect {
                request_assurance: effinterp_proto::RequestAssurance::Exact,
                id: Default::default(),
                operation: effinterp_proto::Operation::new("process.stream_transform"),
                resource: crate::models::common::code_execution_resource(ctx),
                attributes: std::collections::BTreeMap::from([(
                    "transform".into(),
                    effinterp_proto::AttrValue::String("decode".into()),
                )]),
                modality: effinterp_proto::Modality::May,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: effinterp_proto::ExecutionNodeRef(0),
                provenance: vec![model_node],
            });
        }
        fs_full_no_spawn(builder);
    }
}

/// `rev` over stdin, or `tr SET1 SET2` whose SET2 reorders SET1's own
/// characters, as ROT13 (`tr A-Za-z N-ZA-Mn-za-m`) does: each undoes a
/// reversible encoding of its input. Any option, a deleting or squeezing `tr`,
/// or sets that map onto other characters stay plain text transforms.
fn deciphers(argv: &[Word]) -> bool {
    if rev_stream(argv) {
        return true;
    }
    let [name, from, to] = argv else {
        return false;
    };
    if name.as_literal() != Some("tr") || !tr_stream(argv) {
        return false;
    }
    let (Some(from), Some(to)) = (
        from.as_literal().and_then(tr_alphabet),
        to.as_literal().and_then(tr_alphabet),
    ) else {
        return false;
    };
    let mut sorted_from = from.clone();
    sorted_from.sort_unstable();
    sorted_from.dedup();
    let mut sorted_to = to.clone();
    sorted_to.sort_unstable();
    sorted_from.len() == from.len() && sorted_from == sorted_to && from != to
}

/// A `tr` set of plain ASCII characters and ascending `a-z` ranges; escapes,
/// classes and anything GNU and BSD read differently are not expanded. GNU and
/// BSD both read `[` and `]` as literals unless the `[` opens `[:class:]`,
/// `[=c=]` or `[c*n]`, so the common `'[A-Za-z]'` spelling is plain text.
fn tr_alphabet(set: &str) -> Option<Vec<char>> {
    if set.is_empty() || set.starts_with('-') || !set.is_ascii() || set.contains('\\') {
        return None;
    }
    let chars = set.chars().collect::<Vec<_>>();
    if chars.iter().enumerate().any(|(index, c)| {
        *c == '['
            && (matches!(chars.get(index + 1), Some(':' | '='))
                || chars.get(index + 2) == Some(&'*'))
    }) {
        return None;
    }
    let mut expanded = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if chars.get(index + 1) == Some(&'-') && index + 2 < chars.len() {
            let (start, end) = (chars[index], chars[index + 2]);
            if start > end || [start, end].iter().any(|c| matches!(c, '[' | ']')) {
                return None;
            }
            expanded.extend(start..=end);
            index += 3;
        } else {
            expanded.push(chars[index]);
            index += 1;
        }
    }
    Some(expanded)
}
