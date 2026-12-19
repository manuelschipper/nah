//! KeePassXC's `keepassxc-cli` opens one database file; `show` and `export` can print its protected values.

use super::credential_effects::{
    credential_unmodeled_subcommand, emit_printed_local_secret_read, first_plain_word,
    report_unlisted_store_options, state_local_store_metadata_read, unmodeled_local_store_command,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::{credential_resource, selected_item_or_store};
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, Scanned, scan};
use crate::models::common::{Attrs, arg_effect, fs_full_no_spawn};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;
use effinterp_proto::{AttrValue, ProvenanceRef};

// The options every command that opens a database takes, then those of
// `show`, `export` and `ls`. No two of the three share a short name with
// another arity, except `-f`, which `ls` takes as a switch.
const KEEPASSXC_PRINT_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--key-file",
        "-k",
        "--yubikey",
        "-y",
        "--attributes",
        "-a",
        "--format",
        "-f",
    ],
    known_flags: &[
        "--no-password",
        "--quiet",
        "-q",
        "--help",
        "-h",
        "--show-protected",
        "-s",
        "--all",
        "--show-attachments",
        "--totp",
        "-t",
    ],
};
const KEEPASSXC_LIST_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["--key-file", "-k", "--yubikey", "-y"],
    known_flags: &[
        "--no-password",
        "--quiet",
        "-q",
        "--help",
        "-h",
        "--recursive",
        "-R",
        "--flatten",
        "-f",
    ],
};

// The default attributes a database leaves unprotected, and the two fields of
// the entry itself.
const KEEPASSXC_PLAIN_ATTRIBUTES: &[&str] = &["Title", "UserName", "URL", "Notes", "Uuid", "Tags"];

/// Whether `show` prints a value the database protects. Without `--all`, the
/// attributes asked for by name are the whole output, each in clear text.
/// Otherwise `show` prints a fixed set, where `--show-protected` unmasks the
/// protected ones. `--totp` adds the current code to either.
fn show_prints_protected_value(args: &Scanned<'_>) -> bool {
    if args.has(&["--totp", "-t"]) {
        return true;
    }
    let named = args.values_of(&["--attributes", "-a"]);
    if named.is_empty() || args.has(&["--all"]) {
        return args.has(&["--show-protected", "-s"]);
    }
    named.iter().any(|(_, name)| {
        !name.as_literal().is_some_and(|name| {
            KEEPASSXC_PLAIN_ATTRIBUTES
                .iter()
                .any(|plain| plain.eq_ignore_ascii_case(name))
        })
    })
}

pub(super) struct KeepassxcCli;
impl CommandModel for KeepassxcCli {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "filesystem", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/keepassxc-cli@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["keepassxc-cli"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        let command = first_plain_word(ctx.argv);
        let (spec, operands) = match command {
            Some("show") => (&KEEPASSXC_PRINT_FLAGS, 2..=2),
            Some("export") => (&KEEPASSXC_PRINT_FLAGS, 1..=1),
            Some("ls") => (&KEEPASSXC_LIST_FLAGS, 1..=2),
            _ => {
                unmodeled_local_store_command(builder, node);
                return;
            }
        };
        fs_full_no_spawn(builder);
        let args = scan(ctx.argv, spec);
        if args.has(&["--help", "-h"]) {
            return;
        }
        report_unlisted_store_options(builder, node, self.domains(), &args.unknown_flags);
        // The first operand is the command itself.
        let opened = args.operands.get(1..).unwrap_or_default();
        if !operands.contains(&opened.len()) {
            credential_unmodeled_subcommand(builder, node);
            return;
        }
        let key_files = args.values_of(&["--key-file", "-k"]);
        for (index, file) in std::iter::once(opened[0]).chain(key_files) {
            arg_effect(
                builder,
                ctx,
                node,
                index,
                "filesystem.read",
                ctx.resolve_fs_word(file),
                Attrs::from([(
                    "access_purpose".into(),
                    AttrValue::String("program_input".into()),
                )]),
            );
        }
        let database = opened[0].1;
        let target = match command {
            Some("show") if show_prints_protected_value(&args) => {
                selected_item_or_store("keepassxc", Some(database), opened[1].1)
            }
            Some("export") => credential_resource(
                "keepassxc",
                Some(database).filter(|word| word.as_literal().is_some()),
                None,
            ),
            _ => {
                state_local_store_metadata_read(builder);
                return;
            }
        };
        emit_printed_local_secret_read(builder, ctx, node, vec![target]);
    }
}
