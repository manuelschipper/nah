//! SOPS decryption binds secret output to the requested file or to standard output.

use super::CREDENTIAL_READ;
use super::credential_cli_args::{CredentialArgs, stated_credential_args};
use super::credential_effects::{
    credential_unmodeled_subcommand, emit_credential_effects, mark_explicit_credential_value_read,
};
use super::credential_read_output::{credential_read_output_bindings, names_stdout_device};
use super::credential_resource::named_credential_resource;
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{Attrs, arg_effect, fs_full_no_spawn, program_input_attrs};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;
use effinterp_proto::{AttrValue, ProvenanceRef};

// sops options that do not change what a decryption prints: `--extract`
// selects part of the decrypted document, and the types and configuration
// only shape how it is parsed and printed.
const SOPS_VALUES: &[&str] = &[
    "--output",
    "--extract",
    "--input-type",
    "--output-type",
    "--config",
    "--filename-override",
];
const SOPS_SWITCHES: &[&str] = &["-d", "--decrypt", "--ignore-mac", "--verbose"];
const OTHER_MODES: &[&str] = &[
    "-e",
    "--encrypt",
    "-r",
    "--rotate",
    "-i",
    "--in-place",
    "--set",
    "--unset",
    "--show-master-keys",
];

/// SOPS reads options up to the first input operand. The decrypt subcommand
/// has its own option parse before that operand.
fn sops_input(argv: &[Word]) -> (&[Word], Option<(u32, &Word)>) {
    let args = scan(
        argv,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: SOPS_VALUES,
            known_flags: SOPS_SWITCHES,
        },
    );
    let command = args.operands.first().is_some_and(|(index, word)| {
        word.as_literal() == Some("decrypt")
            && args.dashdash.is_none_or(|separator| *index < separator)
    });
    let file = args.operands.get(usize::from(command)).copied();
    let end = file
        .map(|(index, _)| index)
        .into_iter()
        .chain(args.dashdash)
        .min()
        .map_or(argv.len(), |index| index as usize);
    (&argv[..end], file)
}

fn sops_output(args: &CredentialArgs) -> Option<&Word> {
    args.flag("--output")
        .filter(|word| word.as_literal() != Some("") && !names_stdout_device(word))
}

pub(super) struct Sops;
impl CommandModel for Sops {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "filesystem", "network", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/sops@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["sops"]
    }
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let (options, _) = sops_input(argv);
        credential_read_output_bindings(
            sops_output(&CredentialArgs::parse(options, SOPS_VALUES)).is_some(),
        )
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let (options, file) = sops_input(ctx.argv);
        let args = CredentialArgs::parse(options, SOPS_VALUES);
        if ["--help", "-h", "--version", "-v"]
            .iter()
            .any(|flag| args.flag(flag).and_then(Word::as_literal) == Some("true"))
            || matches!(args.verb(0), Some("help" | "h"))
        {
            return;
        }
        let decrypt = args.verb(0) == Some("decrypt")
            || ["-d", "--decrypt"]
                .iter()
                .any(|flag| args.flag(flag).and_then(Word::as_literal) == Some("true"));
        if !decrypt || OTHER_MODES.iter().any(|flag| args.flag(flag).is_some()) {
            credential_unmodeled_subcommand(builder, node);
            return;
        }
        let output = sops_output(&args);
        // A decryption reads the encrypted file and unwraps its data key,
        // locally or through a key service.
        let exact = file
            .is_some_and(|(_, word)| word.as_literal().is_some_and(|file| !file.is_empty()))
            && stated_credential_args(builder, node, options, SOPS_VALUES, SOPS_SWITCHES);
        if !exact {
            credential_unmodeled_subcommand(builder, node);
        }
        if let Some((index, file)) = file {
            arg_effect(
                builder,
                ctx,
                node,
                index,
                "filesystem.read",
                ctx.resolve_fs_word(file),
                program_input_attrs(),
            );
        }
        let mut attrs = Attrs::new();
        mark_explicit_credential_value_read(&mut attrs);
        attrs.insert(
            "output".into(),
            AttrValue::String(if output.is_some() { "file" } else { "stdout" }.into()),
        );
        if let Some(output) = output {
            arg_effect(
                builder,
                ctx,
                node,
                0,
                "filesystem.write",
                ctx.resolve_fs_word(output),
                Attrs::new(),
            );
        }
        emit_credential_effects(
            builder,
            ctx,
            node,
            CREDENTIAL_READ,
            vec![named_credential_resource(
                "sops",
                None,
                file.filter(|_| exact).map(|(_, word)| word),
            )],
            attrs,
            exact,
        );
    }
}
