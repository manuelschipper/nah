//! Credential read output binds audited requests exactly to the selected stream or file.

use super::credential_cli_args::CredentialArgs;
use super::{CREDENTIAL_READ, CREDENTIAL_READ_REQUEST};
use crate::models::{ModelBindingEnd, ModelCausalBinding};
use crate::word::Word;
use effinterp_model_schema::EffectSelection;
use effinterp_proto::Port;

/// Only the audited request certifies where the selected credential read is emitted.
pub(crate) fn credential_read_output_bindings(to_file: bool) -> Vec<ModelCausalBinding> {
    // A conservative read can also exist for unsupported or unresolved controls.
    [
        (
            CREDENTIAL_READ,
            effinterp_proto::CausalAssurance::Conservative,
        ),
        (
            CREDENTIAL_READ_REQUEST,
            effinterp_proto::CausalAssurance::Exact,
        ),
    ]
    .into_iter()
    .map(|(operation, assurance)| ModelCausalBinding {
        assurance,
        from: ModelBindingEnd::Effect {
            operation: operation.into(),
            selection: EffectSelection::All,
        },
        to: if to_file {
            ModelBindingEnd::Effect {
                operation: "filesystem.write".into(),
                selection: EffectSelection::All,
            }
        } else {
            ModelBindingEnd::Port(Port::Stdout)
        },
    })
    .collect()
}

// An output option keeps a read exact only while the printed response still
// carries the secret value: a query naming another field, or silenced output,
// proves no value read.
pub(super) fn credential_output_prints(
    args: &CredentialArgs,
    flags: &[&str],
    prints: impl Fn(&str) -> bool,
) -> bool {
    flags
        .iter()
        .filter_map(|flag| args.flag(flag))
        .all(|value| value.as_literal().is_some_and(&prints))
}

/// Whether an output file option names the program's own standard output.
pub(super) fn names_stdout_device(word: &Word) -> bool {
    matches!(
        word.as_literal(),
        Some("/dev/stdout" | "/dev/fd/1" | "/proc/self/fd/1")
    )
}
