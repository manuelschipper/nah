use effinterp_proto::{CausalAssurance, Port, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::flow::{BindEnd, FlowStage, PortBinding};
use crate::models::InvocationCtx;
use crate::models::stream_decode::unpacked_from_files_attr;
use crate::word::Word;

use super::TarMode;
use super::archive_endpoint::{TarArchiveEndpoint, local_tar_archive, remote_archive_host};
use super::arguments::TarArguments;
use super::environment::tar_options_exact;
use super::options::long_option;

#[derive(Clone, Copy, PartialEq)]
enum AuditedTarBinding {
    CreateStdout,
    /// Creation whose archive is an effect endpoint: a local file, a remote
    /// `host:path` upload, or a symbolic destination. Stdout has its own
    /// variant.
    CreateArchiveEndpoint,
    ExtractStdoutFile,
    ExtractStdoutStdin,
    /// Extraction to stdout with no `-f`: the archive is TAPE's or the
    /// compiled default, which common builds set to standard input (GNU
    /// tar's `DEFAULT_ARCHIVE` is usually `-`; bsdtar reads stdin unless
    /// TAPE is set). Standard input is read as a possible archive, so bytes
    /// piped in are judged as `-f -` would have them; the archive endpoint's
    /// boundary still says the choice is a build's.
    ExtractStdoutDefaultArchive,
}

/// Tar value flow is exact only when the binding and effective invocation are established.
pub(super) fn emit_tar_value_flow(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    arguments: &TarArguments,
    endpoint: &TarArchiveEndpoint,
    source_effects: &[u32],
    archive_effect: Option<u32>,
) {
    let TarArguments {
        ref args,
        ref member_lists,
        ref tar_options,
        ref unknown,
        mode,
        dialect,
        to_stdout,
        force_local,
        binding_shape_known,
        tar_options_empty,
        ..
    } = *arguments;
    let TarArchiveEndpoint {
        ref archive,
        stdio_archive,
        ..
    } = *endpoint;
    let possible = binding_shape_known.then(|| match (mode, to_stdout, archive.as_ref()) {
        (Some(TarMode::Create), false, Some((_, archive)))
            if archive.as_literal() == Some("-") && !source_effects.is_empty() =>
        {
            Some(AuditedTarBinding::CreateStdout)
        }
        // Creating an archive encodes the selected members into whatever
        // `-f` names, whether or not the name resolves statically.
        (Some(mode), false, Some(_))
            if mode.writes_members()
                && !stdio_archive
                && !source_effects.is_empty()
                && archive_effect.is_some() =>
        {
            Some(AuditedTarBinding::CreateArchiveEndpoint)
        }
        (Some(TarMode::Extract), true, Some((_, archive))) if archive.as_literal() == Some("-") => {
            Some(AuditedTarBinding::ExtractStdoutStdin)
        }
        (Some(TarMode::Extract), true, Some((_, archive)))
            if archive
                .as_literal()
                .is_some_and(|archive| local_tar_archive(archive, force_local))
                && archive_effect.is_some() =>
        {
            Some(AuditedTarBinding::ExtractStdoutFile)
        }
        (Some(TarMode::Extract), true, None) => {
            Some(AuditedTarBinding::ExtractStdoutDefaultArchive)
        }
        _ => None,
    });
    let possible = possible.flatten();
    let audited = audited_tar_binding(
        dialect,
        &ctx.argv[..1]
            .iter()
            .cloned()
            .chain(args.iter().map(|(_, word)| word.clone()))
            .collect::<Vec<_>>(),
        archive.as_ref().and_then(|(_, word)| word.as_literal()),
    )
    .filter(|binding| Some(*binding) == possible);
    // An extraction of members to stdout from an archive on disk writes what
    // that file holds, unpacked, as `ar p` and `7z x -so` do; asked before
    // the transform joins the plan.
    let unpacked_from = match possible {
        Some(AuditedTarBinding::ExtractStdoutFile | AuditedTarBinding::ExtractStdoutStdin) => {
            archive
                .as_ref()
                .and_then(|(_, word)| unpacked_from_files_attr(builder, ctx, [word]))
        }
        Some(AuditedTarBinding::ExtractStdoutDefaultArchive) => {
            unpacked_from_files_attr(builder, ctx, std::iter::empty::<&Word>())
        }
        _ => None,
    };
    tar_value_stage(
        builder,
        ctx,
        model_node,
        possible,
        unpacked_from,
        if (audited.is_some() || !member_lists.is_empty() && possible.is_some())
            && (tar_options_empty || tar_options_exact(tar_options.as_ref()))
            && unknown.is_empty()
            && builder.execution_is_exact(builder.current_execution())
        {
            CausalAssurance::Exact
        } else {
            CausalAssurance::Conservative
        },
        source_effects,
        archive_effect,
    );
}

fn audited_tar_binding(
    dialect: super::TarDialect,
    argv: &[Word],
    default_archive: Option<&str>,
) -> Option<AuditedTarBinding> {
    let mut mode = None;
    let mut archive = None;
    let mut to_stdout = false;
    let mut operands = 0;
    let mut compression = 0;
    let mut force_local = dialect == super::TarDialect::Bsd;
    let mut end_of_options = false;
    let mut i = 1;
    while i < argv.len() {
        let word = &argv[i];
        if end_of_options {
            operands += 1;
            i += 1;
            continue;
        }
        let text = match word.as_literal() {
            Some(text) => text,
            // A fixed path prefix prevents expansion into a tar option. The
            // selected members remain symbolic; their content route is known.
            None if i > 1
                && matches!(word.parts.as_slice(), [crate::word::WordPart::Glob(pattern)]
                if pattern.starts_with('/') || pattern.starts_with("./")
                    || pattern.split(['*', '?', '[', '{', '@', '!', '+']).next()
                        .is_some_and(|prefix| !prefix.starts_with('-') && prefix.contains('/'))) =>
            {
                operands += 1;
                i += 1;
                continue;
            }
            None => return None,
        };
        if text == "--" {
            end_of_options = true;
        } else if text.starts_with("--") {
            let (name, attached) = text
                .split_once('=')
                .map_or((text, None), |(n, v)| (n, Some(v)));
            let option = long_option(name, dialect).map(|(name, _)| name);
            match option {
                Some("create" | "extract" | "get") if attached.is_none() => {
                    if mode
                        .replace(if matches!(option, Some("get" | "extract")) {
                            TarMode::Extract
                        } else {
                            TarMode::Create
                        })
                        .is_some()
                    {
                        return None;
                    }
                }
                Some("to-stdout") if attached.is_none() => to_stdout = true,
                Some("gzip" | "bzip2") if attached.is_none() => compression += 1,
                Some("verbose") if attached.is_none() => {}
                Some("no-recursion" | "recursion") if attached.is_none() && operands == 0 => {}
                Some("force-local") if attached.is_none() => force_local = true,
                Some("add-file") => {
                    if attached.is_none() {
                        i += 1;
                        argv.get(i)?.as_literal()?;
                    }
                    operands += 1;
                }
                Some("file" | "directory" | "label") => {
                    let value = if let Some(value) = attached {
                        value
                    } else {
                        i += 1;
                        argv.get(i)?.as_literal()?
                    };
                    if value.is_empty() {
                        return None;
                    }
                    if option == Some("file") && archive.replace(value).is_some() {
                        return None;
                    }
                }
                _ => return None,
            }
        } else if text.starts_with('-') && text != "-" || i == 1 {
            let dashed = text.starts_with('-');
            let letters = text.strip_prefix('-').unwrap_or(text);
            for (offset, letter) in letters.char_indices() {
                match letter {
                    'c' | 'x' => {
                        if mode
                            .replace(if letter == 'c' {
                                TarMode::Create
                            } else {
                                TarMode::Extract
                            })
                            .is_some()
                        {
                            return None;
                        }
                    }
                    'O' => to_stdout = true,
                    'v' => {}
                    'z' | 'j' | 'J' | 'Z' => compression += 1,
                    'f' | 'C' => {
                        let suffix = &letters[offset + 1..];
                        let value = if dashed && !suffix.is_empty() {
                            suffix
                        } else {
                            i += 1;
                            argv.get(i)?.as_literal()?
                        };
                        if value.is_empty() || letter == 'f' && archive.replace(value).is_some() {
                            return None;
                        }
                        if dashed {
                            break;
                        }
                    }
                    _ => return None,
                }
            }
        } else {
            operands += 1;
        }
        i += 1;
    }
    if compression > 1 {
        return None;
    }
    match (mode, to_stdout, archive.or(default_archive), operands) {
        (Some(TarMode::Create), false, Some("-"), 1..) => Some(AuditedTarBinding::CreateStdout),
        (Some(TarMode::Create), false, Some(archive), 1..)
            if local_tar_archive(archive, force_local)
                || (!force_local && remote_archive_host(archive).is_some()) =>
        {
            Some(AuditedTarBinding::CreateArchiveEndpoint)
        }
        (Some(TarMode::Extract), true, Some("-"), 1..) => {
            Some(AuditedTarBinding::ExtractStdoutStdin)
        }
        (Some(TarMode::Extract), true, Some(archive), 1..)
            if local_tar_archive(archive, force_local) =>
        {
            Some(AuditedTarBinding::ExtractStdoutFile)
        }
        (Some(TarMode::Extract), true, None, 1..) => {
            Some(AuditedTarBinding::ExtractStdoutDefaultArchive)
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn tar_value_stage(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    audited: Option<AuditedTarBinding>,
    unpacked_from: Option<(&'static str, &'static str)>,
    assurance: CausalAssurance,
    sources: &[u32],
    archive: Option<u32>,
) {
    let transform = matches!(
        audited,
        Some(
            AuditedTarBinding::ExtractStdoutFile
                | AuditedTarBinding::ExtractStdoutStdin
                | AuditedTarBinding::ExtractStdoutDefaultArchive
        )
    )
    .then(|| {
        builder.effect(effinterp_proto::Effect {
            request_assurance: effinterp_proto::RequestAssurance::Exact,
            id: Default::default(),
            operation: effinterp_proto::Operation::new("process.stream_transform"),
            resource: crate::models::common::code_execution_resource(ctx),
            attributes: [
                ("transform", "extract"),
                ("format", "tar"),
                ("selection", "archive_member"),
            ]
            .into_iter()
            .chain(unpacked_from)
            .map(|(name, value)| {
                (
                    name.into(),
                    effinterp_proto::AttrValue::String(value.into()),
                )
            })
            .collect(),
            modality: effinterp_proto::Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![model_node],
        })
    })
    .flatten();
    let bindings = match audited {
        Some(AuditedTarBinding::CreateStdout) => sources
            .iter()
            .map(|source| PortBinding {
                assurance,
                from: BindEnd::Effect(*source),
                to: BindEnd::Port(Port::Stdout),
            })
            .collect(),
        Some(AuditedTarBinding::CreateArchiveEndpoint) => archive
            .into_iter()
            .flat_map(|archive| {
                sources.iter().map(move |source| PortBinding {
                    assurance,
                    from: BindEnd::Effect(*source),
                    to: BindEnd::Effect(archive),
                })
            })
            .collect(),
        Some(AuditedTarBinding::ExtractStdoutFile) => archive
            .into_iter()
            .zip(transform)
            .flat_map(|(archive, transform)| {
                [
                    PortBinding {
                        assurance,
                        from: BindEnd::Effect(archive),
                        to: BindEnd::Effect(transform),
                    },
                    PortBinding {
                        assurance,
                        from: BindEnd::Effect(transform),
                        to: BindEnd::Port(Port::Stdout),
                    },
                ]
            })
            .collect(),
        Some(
            AuditedTarBinding::ExtractStdoutStdin | AuditedTarBinding::ExtractStdoutDefaultArchive,
        ) => transform
            .into_iter()
            .flat_map(|transform| {
                [
                    PortBinding {
                        assurance,
                        from: BindEnd::Port(Port::Stdin),
                        to: BindEnd::Effect(transform),
                    },
                    PortBinding {
                        assurance,
                        from: BindEnd::Effect(transform),
                        to: BindEnd::Port(Port::Stdout),
                    },
                ]
            })
            .collect(),
        None => Vec::new(),
    };
    if bindings.is_empty() {
        return;
    }
    let mut effects = sources.to_vec();
    effects.extend(archive);
    effects.extend(transform);
    builder.flow_stage(FlowStage {
        execution: Some(builder.current_execution()),
        effects,
        bindings,
        provenance: vec![model_node],
    });
}
