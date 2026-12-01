use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{
    self, archive_member_output_attrs, fs_arg_effect, operand_effect, program_input_attrs,
};
use crate::paths::resolve_fs_word_with_cwd;
use crate::word::Word;

/// An extraction of every member of the archive `source` into `target`.
/// With `list_members` the write names the archive for its members to be
/// listed. `attributes` say how the extractor reads and places those names.
pub(in crate::models) fn emit_whole_archive_extraction(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    (source_index, source): (u32, &Word),
    (target_index, target): (u32, &Word),
    list_members: bool,
    mut attributes: common::Attrs,
) {
    let archive = ctx.resolve_fs_word(source);
    attributes.extend(archive_member_output_attrs());
    attributes.insert("recursive".into(), AttrValue::Bool(true));
    attributes.insert("archive_extraction".into(), AttrValue::Bool(true));
    if list_members && let Some(archive) = common::concrete_fs_path(&archive) {
        attributes.insert(common::EXTRACTS_ARCHIVE.into(), AttrValue::String(archive));
    }
    let read = operand_effect(
        builder,
        ctx,
        model_node,
        source_index,
        source,
        "filesystem.read",
        program_input_attrs(),
    );
    let write = fs_arg_effect(
        builder,
        ctx,
        model_node,
        target_index,
        target,
        "filesystem.write",
        extraction_target(Some(target), ctx.cwd_resource()),
        attributes,
    );
    if write.is_some() {
        // ditto, 7-Zip and Python's extractors make the destination.
        let directory = extraction_directory(target, ctx.cwd_resource());
        note_extracted_entries(builder, &directory, None, true);
    }
    if let (Some(read), Some(write)) = (read, write) {
        builder.transfer_binding(crate::resource_transfer::TransferBinding::new(read, write));
    }
}
/// Everything extracted writes *somewhere under* the target directory;
/// members are unknown statically, so the resource is a pattern.
pub(in crate::models) fn extraction_target(
    dir: Option<&Word>,
    cwd: Option<ResourceExpr>,
) -> ResourceExpr {
    let dir_word = dir.cloned().unwrap_or_else(|| Word::literal("."));
    extraction_scope(extraction_directory(&dir_word, cwd))
}

/// The directory an extractor writes into. One named by an unread shell
/// expansion keeps that expansion's identity
/// ([`crate::paths::bound_shell_path`]), so a later path the shell builds
/// from the same expansion reaches what was extracted there.
pub(in crate::models) fn extraction_directory(
    directory: &Word,
    cwd: Option<ResourceExpr>,
) -> ResourceExpr {
    crate::paths::bound_shell_path(directory, cwd.as_ref())
        .unwrap_or_else(|| resolve_fs_word_with_cwd(directory, cwd))
}

/// An extraction scope covers all descendants, escaping glob syntax in a concrete directory.
pub(crate) fn extraction_scope(directory: ResourceExpr) -> ResourceExpr {
    match directory {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath {
                glob: format!(
                    "{}/**",
                    crate::paths::escape_fs_glob_path(path.trim_end_matches('/'))
                ),
                narrowing: Default::default(),
            },
        },
        other => ResourceExpr::Join {
            parts: vec![
                other,
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath {
                        glob: "**".to_string(),
                        narrowing: Default::default(),
                    },
                },
            ],
        },
    }
}

/// What an extraction into `directory` may create on the host, for a later
/// `cd` that the host's earlier answer would otherwise read as failing:
/// `directory` itself where the extractor makes its destination
/// (`creates_directory`), and every entry beneath it when `members` is
/// `None`. Named members (their paths) bound it instead: each member with its
/// subtree, since a member may be a folder, and the folders between the
/// destination and it. An extraction to stdout writes no entry and states
/// none.
pub(crate) fn note_extracted_entries(
    builder: &PlanBuilder,
    directory: &ResourceExpr,
    members: Option<&[ResourceExpr]>,
    creates_directory: bool,
) {
    if !builder.is_host_realm() {
        return;
    }
    let concrete = |resource: &ResourceExpr| {
        common::concrete_fs_path(resource).filter(|path| path.starts_with('/'))
    };
    let budget = builder.budget();
    let directory = concrete(directory);
    if let Some(directory) = directory.as_deref()
        && creates_directory
    {
        budget.note_extracted_entry(directory);
    }
    let Some(members) = members else {
        if let Some(directory) = &directory {
            budget.note_extracted_tree(directory, false);
        }
        return;
    };
    for member in members.iter().filter_map(concrete) {
        budget.note_extracted_tree(&member, true);
        let mut above = member.as_str();
        while let Some((parent, _)) = above.rsplit_once('/') {
            if parent.is_empty()
                || directory.as_deref().is_none_or(|directory| {
                    !parent.starts_with(&format!("{}/", directory.trim_end_matches('/')))
                })
            {
                break;
            }
            budget.note_extracted_entry(parent);
            above = parent;
        }
    }
}
