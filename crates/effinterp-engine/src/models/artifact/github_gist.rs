use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, fs_arg_effect};

use super::github_release_options::{GhArguments, option_boundary};
use crate::word::Word;

/// Gist create uses stdin when it has no files or when a file operand is `-`.
pub(super) fn gist_create_reads_stdin(args: &GhArguments<'_>, argv: &[Word]) -> bool {
    args.path == "gist create"
        && args.rejected.is_empty()
        && (args.operands.is_empty()
            || args
                .operands
                .iter()
                .any(|&index| argv[index].as_literal() == Some("-")))
}

enum AddInput<'a> {
    File(usize, &'a Word),
    Stdin,
    Unresolved,
}

fn gist_add_input<'a>(args: &'a GhArguments<'_>, argv: &'a [Word]) -> Option<AddInput<'a>> {
    if args.path != "gist edit" || args.operands.len() > 2 || args.last("--remove").is_some() {
        return None;
    }
    let add = args.last("--add")?;
    let filename = add.value.as_ref()?;
    match filename.as_literal() {
        Some("") => return None,
        None => return Some(AddInput::Unresolved),
        Some(_) => {}
    }
    let Some(&index) = args.operands.get(1) else {
        return Some(AddInput::File(add.value_index, filename));
    };
    match argv[index].as_literal() {
        Some("-") => Some(AddInput::Stdin),
        Some("") => Some(AddInput::File(add.value_index, filename)),
        Some(_) => Some(AddInput::File(index, &argv[index])),
        None => Some(AddInput::Unresolved),
    }
}

pub(super) fn gist_add_reads_stdin(args: &GhArguments<'_>, argv: &[Word]) -> bool {
    matches!(gist_add_input(args, argv), Some(AddInput::Stdin))
}

pub(super) fn github_gist_add_file(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    args: &GhArguments<'_>,
) -> Option<u32> {
    match gist_add_input(args, ctx.argv) {
        Some(AddInput::File(index, word)) => fs_arg_effect(
            builder,
            ctx,
            node,
            index as u32,
            word,
            "filesystem.read",
            ctx.resolve_fs_word(word),
            Attrs::new(),
        ),
        Some(AddInput::Unresolved) => {
            option_boundary(
                builder,
                node,
                "--add",
                &["filesystem", "dataflow"],
                "could not establish the input file or stdin",
            );
            None
        }
        _ => None,
    }
}
