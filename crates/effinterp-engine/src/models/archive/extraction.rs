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
    let directory = extraction_directory(
        builder,
        ctx,
        model_node,
        target,
        ExtractionBase::WorkingDirectory,
    );
    let write = fs_arg_effect(
        builder,
        ctx,
        model_node,
        target_index,
        target,
        "filesystem.write",
        directory.scope(),
        directory.mark(attributes),
    );
    if write.is_some() {
        // ditto, 7-Zip and Python's extractors make the destination.
        note_extracted_entries(builder, &directory.resource, None, true);
    }
    if let (Some(read), Some(write)) = (read, write) {
        builder.transfer_binding(crate::resource_transfer::TransferBinding::new(read, write));
    }
}
/// An extraction of every member of an archive read from standard input
/// (`7z x -si -oout`) into `target`. The extractor decodes the archive as
/// a decompressor piped into it would, so it states that decode,
/// `decode_attributes` naming the format, fed by stdin and writing each
/// member, as tar's own `-z` does; a stdin redirected from a file on disk
/// says so ([`crate::models::stream_decode::DECOMPRESSED_FROM`]), so the
/// decoded-payload rule tells request bytes from a local archive.
pub(in crate::models) fn emit_stdin_archive_extraction(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    (target_index, target): (u32, &Word),
    decode_attributes: &[(&'static str, &'static str)],
    mut attributes: common::Attrs,
) {
    use crate::flow::{BindEnd, FlowStage, PortBinding};
    attributes.extend(archive_member_output_attrs());
    attributes.insert("recursive".into(), AttrValue::Bool(true));
    attributes.insert("archive_extraction".into(), AttrValue::Bool(true));
    // Asked before the member writes join the plan: they are not earlier
    // steps of the call.
    let unpacked_from = crate::models::stream_decode::unpacked_from_files_attr(
        builder,
        ctx,
        std::iter::empty::<&Word>(),
    );
    let directory = extraction_directory(
        builder,
        ctx,
        model_node,
        target,
        ExtractionBase::WorkingDirectory,
    );
    let Some(write) = fs_arg_effect(
        builder,
        ctx,
        model_node,
        target_index,
        target,
        "filesystem.write",
        directory.scope(),
        directory.mark(attributes),
    ) else {
        return;
    };
    note_extracted_entries(builder, &directory.resource, None, true);
    let mut decode_attributes = decode_attributes.to_vec();
    decode_attributes.extend(unpacked_from);
    let Some(decode) = crate::models::stream_decode::stream_transform(
        builder,
        ctx,
        model_node,
        &decode_attributes,
    ) else {
        return;
    };
    let binding = |from, to| PortBinding {
        assurance: effinterp_proto::CausalAssurance::Conservative,
        from,
        to,
    };
    let stdin = BindEnd::Port(effinterp_proto::Port::Stdin);
    builder.flow_stage(FlowStage {
        execution: Some(builder.current_execution()),
        effects: vec![decode, write],
        bindings: vec![
            binding(stdin.clone(), BindEnd::Effect(write)),
            binding(stdin, BindEnd::Effect(decode)),
            binding(BindEnd::Effect(decode), BindEnd::Effect(write)),
        ],
        provenance: vec![model_node],
    });
}

/// The directory an extractor writes into or changes to (`tar -C`, 7-Zip's
/// `-o`, `unzip -d`), taken from `base`. One named by an unread shell
/// expansion keeps that expansion's identity
/// ([`crate::paths::bound_shell_path`]), so a later path the shell builds
/// from the same expansion reaches what was extracted there.
///
/// A literal one has its `..` resolved as the kernel does, through links
/// ([`common::follow_parent_links`]): under a cwd entered through a link,
/// `-C ../out` names the folder beside the link's target, as the launch of
/// `../out/run` that follows reads it. A directory the host shows cannot
/// be reached makes the extractor fail before it writes; it keeps its
/// spelling, so a write the plan states is never dropped on that answer.
///
/// From a working directory whose path the plan does not know (`cd
/// "$(mktemp -d)"`), a literal relative folder keeps its spelling from that
/// directory ([`common::unknown_cwd_spelling`]), so a later use of the same
/// spelling reaches what was extracted beneath it.
pub(in crate::models) fn extraction_directory(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    directory: &Word,
    base: ExtractionBase,
) -> ExtractionDirectory {
    let folder = |resource| ExtractionDirectory {
        resource,
        unwalked: None,
    };
    let from_cwd = matches!(base, ExtractionBase::WorkingDirectory);
    let base = match base {
        ExtractionBase::WorkingDirectory => ctx.cwd_resource(),
        ExtractionBase::Folder(folder) => folder,
    };
    if let Some(bound) = crate::paths::bound_shell_path(directory, base.as_ref()) {
        return folder(bound);
    }
    let lexical = resolve_fs_word_with_cwd(directory, base.clone());
    let spelled = directory.as_literal().and_then(|text| {
        if text.starts_with('/') {
            return Some((text.to_string(), false));
        }
        let base = common::concrete_fs_path(base.as_ref()?)?;
        base.starts_with('/')
            .then(|| (format!("{}/{text}", base.trim_end_matches('/')), true))
    });
    let Some((spelled, relative)) = spelled else {
        let unwalked = from_cwd
            .then(|| common::unknown_cwd_spelling(builder, ctx, directory.as_literal()?))
            .flatten();
        return ExtractionDirectory {
            resource: lexical,
            unwalked,
        };
    };
    let mut resource = lexical.clone();
    if !common::follow_parent_links(
        builder,
        ctx,
        &Word::literal(spelled.clone()),
        &mut resource,
        &[model_node],
    ) {
        return folder(lexical);
    }
    let unwalked = matches!(resource, ResourceExpr::Unresolved { .. })
        .then(|| common::unwalked_spelling_at(builder, ctx, &spelled, relative))
        .flatten();
    ExtractionDirectory { resource, unwalked }
}

/// What an extractor's folder word is resolved from.
pub(in crate::models) enum ExtractionBase {
    /// The invocation's working directory.
    WorkingDirectory,
    /// A folder an earlier option chose, such as the first `-C` of `tar -C a
    /// -C b`.
    Folder(Option<ResourceExpr>),
}

/// A folder an extractor writes beneath ([`extraction_directory`]).
pub(in crate::models) struct ExtractionDirectory {
    /// The folder.
    pub(in crate::models) resource: ResourceExpr,
    /// Its [`effinterp_proto::unwalked_spelling`], where the host left its
    /// `..` walk unanswered or the working directory it is spelled from is
    /// unknown: a later use of the same spelling from the same working
    /// directory reaches what was extracted beneath it.
    pub(in crate::models) unwalked: Option<String>,
}

impl ExtractionDirectory {
    /// Everything written beneath the folder; members are unknown
    /// statically, so the resource is a pattern.
    pub(in crate::models) fn scope(&self) -> ResourceExpr {
        extraction_scope(self.resource.clone())
    }

    /// `attributes` of a write beneath the folder, with its unwalked
    /// spelling.
    pub(in crate::models) fn mark(&self, attributes: common::Attrs) -> common::Attrs {
        common::with_unwalked_spelling(attributes, self.unwalked.clone())
    }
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

/// A read of the archive `source` whose output goes to stdout: a listing or
/// the control fields it prints, or, with `member_format`, the bytes of
/// members it unpacks (`dpkg-deb --fsys-tarfile`, `ar p`), stated as an
/// extracting stream transform the way `unzip -p` and `tar -xO` are. An
/// extraction from files on disk says so
/// ([`crate::models::stream_decode::DECOMPRESSED_FROM`]).
pub(in crate::models) fn emit_archive_read_to_stdout(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    (source_index, source): (u32, &Word),
    member_format: Option<&str>,
) {
    use crate::flow::{BindEnd, FlowStage, PortBinding};
    use effinterp_proto::{CausalAssurance, Port};

    let from_files = crate::models::stream_decode::unpacked_from_files_attr(builder, ctx, [source]);
    let Some(read) = operand_effect(
        builder,
        ctx,
        model_node,
        source_index,
        source,
        "filesystem.read",
        program_input_attrs(),
    ) else {
        return;
    };
    let mut effects = vec![read];
    let mut bindings = vec![PortBinding {
        assurance: CausalAssurance::Conservative,
        from: BindEnd::Effect(read),
        to: BindEnd::Port(Port::Stdout),
    }];
    if let Some(format) = member_format
        && let Some(transform) = crate::models::stream_decode::stream_transform(
            builder,
            ctx,
            model_node,
            &[
                ("transform", "extract"),
                ("format", format),
                ("selection", "archive_member"),
            ]
            .into_iter()
            .chain(from_files)
            .collect::<Vec<_>>(),
        )
    {
        effects.push(transform);
        bindings.extend([
            PortBinding {
                assurance: CausalAssurance::Conservative,
                from: BindEnd::Effect(read),
                to: BindEnd::Effect(transform),
            },
            PortBinding {
                assurance: CausalAssurance::Conservative,
                from: BindEnd::Effect(transform),
                to: BindEnd::Port(Port::Stdout),
            },
        ]);
    }
    builder.flow_stage(FlowStage {
        execution: Some(builder.current_execution()),
        effects,
        bindings,
        provenance: vec![model_node],
    });
}
