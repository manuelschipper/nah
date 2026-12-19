use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, Scanned, scan};
use crate::models::common::{
    boundary, filesystem_read_stdout_binding, fs_full_no_spawn, operand_effect,
    operands_read_stdin, program_input_attrs, record_rejected_options, stdin_stdout_binding,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// `base64` and `base32` are stdin/stdout byte transforms that read a FILE
/// operand when given, in both directions. `-D` decodes in BSD base64 and in
/// uutils coreutils, so it is read as a decode on every host.
pub(super) struct Base64;

const BASE64_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &["-w", "--wrap"],
    known_flags: &[
        "-d",
        "-D",
        "--decode",
        "-i",
        "--ignore-garbage",
        "--help",
        "--version",
    ],
};

fn base64_decodes(scanned: &Scanned<'_>) -> bool {
    scanned.has(&["-d", "-D", "--decode"])
}

fn scan_base64(argv: &[Word]) -> (Scanned<'_>, Vec<(u32, String)>) {
    let mut scanned = scan(argv, &BASE64_SPEC);
    let rejected = scanned.take_rejected_long_options(argv, |name| {
        BASE64_SPEC
            .known_flags
            .iter()
            .chain(BASE64_SPEC.value_flags)
            // Apple accepts these options with values. Their effects are
            // outside the common base encoding grammar.
            .copied()
            .chain(["--break", "--breaks", "--input", "--output"])
            .any(|option| option.starts_with(name))
    });
    (scanned, rejected)
}

/// The invocation as a reviewed stream: every option literal and at most one
/// operand. The operand may be a pattern or a symbolic path where option
/// parsing cannot reinterpret it, or beside a literal decode option, where
/// no option it could spell instead makes the call do anything but decode,
/// print help or fail.
fn base64_stream(argv: &[Word], scanned: &Scanned<'_>) -> bool {
    base64_options_reviewed(argv, scanned)
        && scanned.operands.iter().all(|(index, word)| {
            word.as_literal().is_some()
                || base64_decodes(scanned)
                || crate::models::registry::reviewed_read_operand(word, *index, scanned.dashdash)
        })
}

/// Whether every option is literal and accepted beside at most one operand,
/// whatever that operand is. One the engine cannot resolve (`base64 "$f"`)
/// may still spell an option, but as a file it is the call's input.
fn base64_options_reviewed(argv: &[Word], scanned: &Scanned<'_>) -> bool {
    argv.iter().enumerate().all(|(index, word)| {
        word.as_literal().is_some()
            || scanned
                .operands
                .iter()
                .any(|(operand, _)| *operand == index as u32)
    }) && scanned.unknown_flags.is_empty()
        && !scanned.has(&["--help", "--version"])
        && scanned.operands.len() <= 1
        && scanned.flags.iter().all(|flag| accepts(argv, flag))
}

/// Whether base64 accepts `flag` as written: a wrap width is a decimal
/// number, and no other option takes a value.
fn accepts(argv: &[Word], flag: &crate::models::args::Flag<'_>) -> bool {
    if BASE64_SPEC.value_flags.contains(&flag.name) {
        flag.value
            .as_ref()
            .and_then(Word::as_literal)
            .is_some_and(|value| {
                !value.is_empty()
                    && value.bytes().all(|byte| byte.is_ascii_digit())
                    && value.parse::<u64>().is_ok()
            })
    } else {
        !argv[flag.index as usize].literal_prefix().contains('=')
    }
}

impl CommandModel for Base64 {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/base64@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["base64", "base32"]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        use crate::models::ModelBindingEnd;
        use effinterp_model_schema::EffectSelection;
        use effinterp_proto::{CausalAssurance, Port};
        let (scanned, rejected) = scan_base64(argv);
        if !rejected.is_empty() || !base64_stream(argv, &scanned) {
            // Rejected or unresolved selectors retain possible byte
            // dependencies without certifying a transform.
            let mut bindings = Vec::new();
            if operands_read_stdin(&scanned.operands) {
                bindings.push(stdin_stdout_binding());
            }
            if scanned
                .operands
                .iter()
                .any(|(_, word)| word.as_literal() != Some("-"))
            {
                bindings.push(filesystem_read_stdout_binding());
            }
            return bindings;
        }
        // An operand that is not literal may name a file or spell `-`.
        let symbolic = scanned
            .operands
            .iter()
            .any(|(_, operand)| operand.as_literal().is_none());
        let mut sources = Vec::new();
        if operands_read_stdin(&scanned.operands) || symbolic {
            sources.push(ModelBindingEnd::Port(Port::Stdin));
        }
        if !operands_read_stdin(&scanned.operands) {
            sources.push(ModelBindingEnd::Effect {
                operation: "filesystem.read".into(),
                selection: EffectSelection::All,
            });
        }
        let output = ModelBindingEnd::Port(Port::Stdout);
        let transform = ModelBindingEnd::Effect {
            operation: "process.stream_transform".into(),
            selection: EffectSelection::All,
        };
        let mut bindings = Vec::new();
        for source in sources {
            bindings.push(ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: source.clone(),
                to: output.clone(),
            });
            if base64_decodes(&scanned) {
                bindings.push(ModelCausalBinding {
                    assurance: CausalAssurance::Exact,
                    from: source,
                    to: transform.clone(),
                });
            }
        }
        if base64_decodes(&scanned) {
            bindings.push(ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: transform,
                to: output,
            });
        }
        bindings
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let (scanned, rejected) = scan_base64(ctx.argv);
        record_rejected_options(builder, model_node, &rejected);
        // Only a whole `--help` or `--version` prints and ends the call; one
        // with a value attached is an option base64 rejects as written.
        if scanned.informational(ctx.argv) {
            return;
        }
        let audited = base64_stream(ctx.argv, &scanned);
        // Decoding is a typed policy fact. Encoding still carries bytes through
        // the direct causal binding without adding an untranslatable effect.
        if audited && rejected.is_empty() && base64_decodes(&scanned) {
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
        } else if !audited {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem"), Domain::new("process")],
                provenance: vec![model_node],
                limit: None,
                detail: Some(
                    "base encoding stream selection or option grammar is unresolved".into(),
                ),
            });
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
                if base64_options_reviewed(ctx.argv, &scanned) {
                    program_input_attrs()
                } else {
                    Default::default()
                },
            );
        }
        fs_full_no_spawn(builder);
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem"],
            &scanned.unknown_flags,
        );
        let rejected = scanned
            .flags
            .iter()
            .filter(|flag| !accepts(ctx.argv, flag))
            .map(|flag| {
                builder.reject_argument(model_node, flag.index);
                ctx.argv[flag.index as usize].render_raw()
            })
            .collect::<Vec<_>>();
        if !rejected.is_empty() {
            boundary(
                builder,
                model_node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                &format!("rejected options: {}", rejected.join(", ")),
            );
        }
    }
}
