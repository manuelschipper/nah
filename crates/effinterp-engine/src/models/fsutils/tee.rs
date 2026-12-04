use effinterp_proto::{ProvenanceRef, RequestAssurance};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, Scanned, scan};
use crate::models::common::{
    attrs, fs_full_no_spawn, program_output_attrs, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

use super::operand_requests::requested_operand_effect;

/// tee predicts file bytes only when every applicable option reading is
/// certain and agrees on append versus truncate.
pub(super) struct Tee;

const TEE_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &[],
    known_flags: &[
        "-a",
        "--append",
        "-i",
        "--ignore-interrupts",
        "-p",
        "--output-error",
    ],
};

/// BSD tee, which macOS ships, accepts only these and rejects any other
/// option before it opens a file.
const BSD_TEE_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[],
    known_flags: &["-a", "-i"],
};

/// GNU `--output-error[=MODE]` only changes how tee reports a failed write.
/// Its mode is optional and attached; an invalid one makes tee exit before
/// it opens any file, so only a valid spelling is a known flag. The other
/// long options take no value, and GNU tee rejects one given a value
/// (`--append=true`) the same way.
fn tee_scan(argv: &[Word]) -> Scanned<'_> {
    let mut scanned = scan(argv, &TEE_SPEC);
    let mut invalid = Vec::new();
    scanned.flags.retain(|flag| {
        let valid = !flag.name.starts_with("--")
            || argv[flag.index as usize].as_literal().is_some_and(|word| {
                match word.split_once('=').map(|(_, mode)| mode) {
                    None => true,
                    Some("warn" | "warn-nopipe" | "exit" | "exit-nopipe") => {
                        flag.name == "--output-error"
                    }
                    Some(_) => false,
                }
            });
        if !valid {
            invalid.push((flag.index, flag.name.to_string()));
        }
        valid
    });
    scanned.unknown_flags.extend(invalid);
    scanned.unknown_flags.sort();
    scanned
}

/// BSD tee stops reading options at the first file, so every later word,
/// `--` and option spellings included, names a file.
fn bsd_tee_scan(argv: &[Word]) -> Scanned<'_> {
    let scanned = scan(argv, &BSD_TEE_SPEC);
    let Some(&(first, _)) = scanned
        .operands
        .first()
        .filter(|(first, _)| scanned.dashdash.is_none_or(|dashdash| *first < dashdash))
    else {
        return scanned;
    };
    let mut scanned = scan(&argv[..first as usize], &BSD_TEE_SPEC);
    scanned
        .operands
        .extend((first..argv.len() as u32).map(|index| (index, &argv[index as usize])));
    scanned
}

/// One way a host's tee reads its argv. GNU tee takes an option after a file
/// as an option; BSD tee takes it as another file.
struct TeeReading<'a> {
    scanned: Scanned<'a>,
    bsd: bool,
}

impl<'a> TeeReading<'a> {
    /// The readings of tee on a host: its own, or, on an unknown host, both.
    fn of(argv: &'a [Word], dialect: effinterp_proto::OsDialect) -> Vec<Self> {
        let gnu = || TeeReading {
            scanned: tee_scan(argv),
            bsd: false,
        };
        let bsd = || TeeReading {
            scanned: bsd_tee_scan(argv),
            bsd: true,
        };
        match dialect {
            effinterp_proto::OsDialect::Macos => vec![bsd()],
            effinterp_proto::OsDialect::Unknown => vec![gnu(), bsd()],
            effinterp_proto::OsDialect::Linux | effinterp_proto::OsDialect::Windows => {
                vec![gnu()]
            }
        }
    }

    fn appends(&self) -> bool {
        self.scanned.has(&["-a", "--append"])
    }

    /// Whether the words allow only this reading: tee reads every option
    /// and no word the shell expands may turn out to be one. GNU tee reads a
    /// word before `--` as an option wherever it stands, and under
    /// POSIXLY_CORRECT stops at the first file as BSD tee does, so an option
    /// after a file leaves its reading open. BSD tee reads options only
    /// up to the first file.
    fn certain(&self, argv: &[Word]) -> bool {
        let first_operand = self.scanned.operands.first().map(|(index, _)| *index);
        let options_end = if self.bsd {
            self.scanned.dashdash.or(first_operand).map(|end| end + 1)
        } else {
            self.scanned.dashdash
        }
        .map_or(argv.len(), |end| end as usize);
        self.scanned.unknown_flags.is_empty()
            && (self.bsd
                || self
                    .scanned
                    .flags
                    .iter()
                    .all(|flag| first_operand.is_none_or(|first| flag.index < first)))
            && argv[..options_end]
                .iter()
                .all(|word| word.as_literal().is_some())
    }
}

/// Whether `tee`, run as `argv` on a host of `dialect`, empties the files it
/// names: every reading the host allows writes them without appending. A
/// word after `--` is a file even when it is spelled like an option.
pub(in crate::models) fn tee_truncates(argv: &[Word], dialect: effinterp_proto::OsDialect) -> bool {
    argv.iter().all(|word| word.as_literal().is_some())
        && TeeReading::of(argv, crate::models::utility_dialect(argv, dialect))
            .iter()
            .all(|reading| reading.scanned.unknown_flags.is_empty() && !reading.appends())
}

/// The one file every applicable interpretation of tee's argv truncates.
/// The output is a verbatim copy of stdin only for this unambiguous mode.
pub(crate) fn tee_single_file_output(
    argv: &[Word],
    dialect: effinterp_proto::OsDialect,
) -> Option<&Word> {
    let readings = TeeReading::of(argv, crate::models::utility_dialect(argv, dialect));
    let [(_, file)] = readings.first()?.scanned.operands.as_slice() else {
        return None;
    };
    (file
        .as_literal()
        .is_some_and(|path| !matches!(path, "" | "-"))
        && readings.iter().all(|reading| {
            reading.certain(argv)
                && !reading.appends()
                && matches!(reading.scanned.operands.as_slice(), [(_, operand)] if operand == file)
        }))
    .then_some(*file)
}

impl CommandModel for Tee {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/tee@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["tee"]
    }

    /// tee copies its stdin unchanged to stdout and to each file operand.
    /// Appending keeps what the file held before, so only a truncating copy
    /// makes a file's contents exactly its stdin.
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        use crate::models::ModelBindingEnd;
        use effinterp_proto::{CausalAssurance, Port};
        let scanned = tee_scan(argv);
        if !scanned.unknown_flags.is_empty() {
            return Vec::new();
        }
        vec![
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: ModelBindingEnd::Port(Port::Stdin),
                to: ModelBindingEnd::Port(Port::Stdout),
            },
            ModelCausalBinding {
                assurance: if scanned.has(&["-a", "--append"]) {
                    CausalAssurance::Conservative
                } else {
                    CausalAssurance::Exact
                },
                from: ModelBindingEnd::Port(Port::Stdin),
                to: ModelBindingEnd::Effect {
                    operation: "filesystem.write".into(),
                    selection: effinterp_model_schema::EffectSelection::All,
                },
            },
        ]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let readings = TeeReading::of(ctx.argv, ctx.utility_dialect(builder));
        // Literal stdin is the exact bytes written to every literal file
        // operand, here or behind a wrapper such as `sudo` that passes stdin
        // on, when every reading the host allows is certain and they agree
        // on the mode. A file holding NUL bytes is not predicted shell
        // source.
        let content = ctx.stdin_literal().filter(|content| {
            !content.contains('\0')
                && readings.iter().all(|reading| {
                    reading.certain(ctx.argv) && reading.appends() == readings[0].appends()
                })
        });
        if readings
            .iter()
            .any(|reading| !reading.scanned.unknown_flags.is_empty())
        {
            builder.argument_rejection(model_node, "tee option grammar may reject these arguments");
        }
        let mut written = Vec::new();
        for (position, reading) in readings.iter().enumerate() {
            // A second reading can recover file names the first treats as options.
            // Without `-a` tee opens each file truncated, so what it held is
            // gone whatever stdin supplies.
            let append = reading.appends();
            let mut attributes = attrs(&[("append", append), ("truncate", !append)]);
            attributes.extend(program_output_attrs());
            // tee opens every file operand for writing; an option the model
            // does not read may change that.
            let request_assurance = if reading.scanned.unknown_flags.is_empty() {
                RequestAssurance::Exact
            } else {
                RequestAssurance::Conservative
            };
            let mut recovered = false;
            for (index, operand) in &reading.scanned.operands {
                if operand.as_literal() == Some("-") || written.contains(index) {
                    continue;
                }
                written.push(*index);
                recovered = true;
                let slot = requested_operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    operand,
                    "filesystem.write",
                    attributes.clone(),
                    request_assurance,
                );
                if let (0, Some(slot), Some(content), Some(_)) =
                    (position, slot, content, operand.as_literal())
                {
                    builder.predict_written_content(
                        slot,
                        content.as_bytes(),
                        append,
                        ctx.stdin.is_some_and(|stdin| stdin.spelled),
                        |resource, path| ctx.nest.source_mutation_may_alias(resource, path),
                    );
                }
            }
            if position == 0 || recovered {
                unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    &["filesystem"],
                    &reading.scanned.unknown_flags,
                );
            }
        }
        fs_full_no_spawn(builder);
    }
}
