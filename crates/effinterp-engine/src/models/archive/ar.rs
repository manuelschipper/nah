//! `ar`, read as an extractor: `x` unpacks members, `t` lists them and `p`
//! prints them (binutils ar(1); the BSD and LLVM `ar` read these keys the same
//! way). A Debian package is an `ar` archive, so `ar x pkg.deb` is one way to
//! unpack a downloaded package.
//!
//! Unsupported: the keys that change an archive (`d`, `m`, `q`, `r`, `s`)
//! keep an unmodeled-subcommand boundary.

use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::strip_literal_prefix;
use crate::models::common::{
    archive_member_output_attrs, boundary, fs_arg_effect, fs_full_no_spawn, operand_effect,
    program_input_attrs, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::paths::resolve_fs_word_with_cwd;
use crate::word::Word;

use super::extraction::{
    emit_archive_read_to_stdout, emit_whole_archive_extraction, extraction_directory,
    note_extracted_entries,
};

pub(super) struct Ar;

/// binutils ar's long options that take a value, detached or after `=`.
const AR_VALUE_OPTIONS: &[&str] = &["--plugin", "--target", "--output", "--record-libdeps"];

impl CommandModel for Ar {
    fn id(&self) -> &'static str {
        "binutils/ar@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["ar"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let domains = self.domains();
        // The first word that is not a long option holds the key: one
        // operation letter and its modifiers, with an optional leading `-`.
        // Long options may come anywhere before `--`; `--output DIR` sets
        // where `x` writes.
        let mut key: Option<(u32, &str)> = None;
        let mut key_unread = false;
        let mut output: Option<(u32, Word)> = None;
        let mut operands: Vec<(u32, &Word)> = Vec::new();
        let mut unknown = Vec::new();
        let mut options_done = false;
        let mut index = 1;
        while index < ctx.argv.len() {
            let word = &ctx.argv[index];
            let position = index as u32;
            index += 1;
            let head = word.literal_prefix();
            if !options_done && word.as_literal() == Some("--") {
                options_done = true;
                continue;
            }
            // A long option's name is literal even where its attached value
            // is not (`--output="$OUT"`).
            if !options_done
                && let Some(long) = head.strip_prefix("--").filter(|long| !long.is_empty())
                && (word.as_literal().is_some() || long.contains('='))
            {
                let (name, attached) = match long.split_once('=') {
                    Some((name, _)) => (name, true),
                    None => (long, false),
                };
                let name = format!("--{name}");
                if matches!(name.as_str(), "--help" | "--version") {
                    return;
                }
                if AR_VALUE_OPTIONS.contains(&name.as_str()) {
                    let value = if attached {
                        Some((position, strip_literal_prefix(word, name.len() + 1)))
                    } else {
                        index += 1;
                        ctx.argv
                            .get(index - 1)
                            .map(|value| ((index - 1) as u32, value.clone()))
                    };
                    if name == "--output" {
                        output = value;
                    }
                } else if name != "--thin" {
                    unknown.push((position, name));
                }
                continue;
            }
            if key.is_some() {
                operands.push((position, word));
                continue;
            }
            match word.as_literal() {
                // AIX's object mode option, which binutils accepts and ignores.
                Some(text) if !options_done && text.starts_with("-X") => {}
                Some(text) => key = Some((position, text.strip_prefix('-').unwrap_or(text))),
                None => {
                    key_unread = true;
                    unknown.push((position, "$KEY".to_owned()));
                    break;
                }
            }
        }
        fs_full_no_spawn(builder);
        let Some((key_index, key)) = key else {
            if !key_unread {
                builder.argument_rejection(model_node, "ar needs an operation key");
            }
            unrecognized_arguments_boundary(builder, model_node, domains, &unknown);
            return;
        };
        // `s` is a modifier beside an operation, and the operation that
        // writes an archive index (as `ranlib` does) only on its own.
        let mut operations = key
            .chars()
            .filter(|letter| "dmpqrtx".contains(*letter))
            .collect::<Vec<_>>();
        if operations.is_empty() && key.contains('s') {
            operations.push('s');
        }
        // `N` takes its count before the archive.
        let operands = operands
            .get(usize::from(key.contains('N'))..)
            .unwrap_or_default();
        match (operations.as_slice(), operands) {
            (['x'], [archive, members @ ..]) => {
                let directory = output.unwrap_or((key_index, Word::literal(".")));
                emit_ar_extraction(builder, ctx, model_node, *archive, members, &directory);
            }
            (['t'], [archive, ..]) => {
                emit_archive_read_to_stdout(builder, ctx, model_node, *archive, None);
            }
            (['p'], [archive, ..]) => {
                emit_archive_read_to_stdout(builder, ctx, model_node, *archive, Some("ar"));
            }
            ([operation], _) if "dmqrs".contains(*operation) => boundary(
                builder,
                model_node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                BoundaryClass::Unmodeled,
                domains,
                "ar keys that change an archive are unmodeled",
            ),
            _ => builder.argument_rejection(
                model_node,
                "ar needs one operation key and an archive operand",
            ),
        }
        unrecognized_arguments_boundary(builder, model_node, domains, &unknown);
    }
}

/// `ar x ARCHIVE [MEMBER...]`: every member, or the named ones, written below
/// `directory` at the member's name.
fn emit_ar_extraction(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    archive: (u32, &Word),
    members: &[(u32, &Word)],
    (directory_index, directory): &(u32, Word),
) {
    if members.is_empty()
        || members
            .iter()
            .any(|(_, member)| member.as_literal().is_none())
    {
        emit_whole_archive_extraction(
            builder,
            ctx,
            model_node,
            archive,
            (*directory_index, directory),
            false,
            Default::default(),
        );
        return;
    }
    let Some(read) = operand_effect(
        builder,
        ctx,
        model_node,
        archive.0,
        archive.1,
        "filesystem.read",
        program_input_attrs(),
    ) else {
        return;
    };
    let base = extraction_directory(
        builder,
        ctx,
        model_node,
        directory,
        super::ExtractionBase::WorkingDirectory,
    )
    .resource;
    let mut written = Vec::new();
    for (index, member) in members {
        let resource = resolve_fs_word_with_cwd(member, Some(base.clone()));
        if let Some(write) = fs_arg_effect(
            builder,
            ctx,
            model_node,
            *index,
            member,
            "filesystem.write",
            resource.clone(),
            archive_member_output_attrs(),
        ) {
            builder.transfer_binding(crate::resource_transfer::TransferBinding::new(read, write));
            written.push(resource);
        }
    }
    note_extracted_entries(builder, &base, Some(&written), false);
}
