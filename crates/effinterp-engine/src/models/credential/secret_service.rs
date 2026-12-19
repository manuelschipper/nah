//! libsecret's `secret-tool` reads items of the freedesktop Secret Service (GNOME Keyring, KWallet).

use super::credential_effects::{
    credential_unmodeled_subcommand, emit_printed_local_secret_read, first_plain_word,
    report_unlisted_store_options,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::{join_credential_path, selected_item_or_store};
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::fs_full_no_spawn;
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;
use effinterp_proto::ProvenanceRef;

// GLib's option parser adds the help options and accepts no abbreviation.
const SECRET_TOOL_LOOKUP_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[],
    known_flags: &["--help", "--help-all", "-h", "-?"],
};
const SECRET_TOOL_SEARCH_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[],
    known_flags: &[
        "--all",
        "-a",
        "--unlock",
        "--help",
        "--help-all",
        "-h",
        "-?",
    ],
};

pub(super) struct SecretTool;
impl CommandModel for SecretTool {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/secret-tool@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["secret-tool"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        // `lookup` prints the bare secret. `search` prints a `secret =` line
        // for every item it finds: it always loads the secrets, and
        // `--unlock` only adds the items of a locked collection.
        let spec = match first_plain_word(ctx.argv) {
            Some("search") => &SECRET_TOOL_SEARCH_FLAGS,
            _ => &SECRET_TOOL_LOOKUP_FLAGS,
        };
        let args = scan(ctx.argv, spec);
        if args.has(&["--help", "--help-all", "-h", "-?"]) {
            return;
        }
        // `store`, `clear` and `lock` print nothing stored.
        let [(_, command), pairs @ ..] = args.operands.as_slice() else {
            return;
        };
        if !matches!(command.as_literal(), Some("lookup" | "search")) {
            credential_unmodeled_subcommand(builder, node);
            return;
        }
        report_unlisted_store_options(builder, node, self.domains(), &args.unknown_flags);
        // The operands are attribute and value pairs, which a symbolic word
        // may complete; the tool refuses a literal list that leaves one open.
        let words: Vec<_> = pairs.iter().map(|(_, word)| *word).collect();
        if words.is_empty()
            || words.len() % 2 == 1 && words.iter().all(|word| word.as_literal().is_some())
        {
            credential_unmodeled_subcommand(builder, node);
            return;
        }
        let item = words
            .iter()
            .fold(None, |path: Option<Word>, word| {
                join_credential_path(path.as_ref(), Some(word))
            })
            .unwrap_or_else(|| Word::literal(""));
        emit_printed_local_secret_read(
            builder,
            ctx,
            node,
            vec![selected_item_or_store("secret-service", None, &item)],
        );
    }
}
