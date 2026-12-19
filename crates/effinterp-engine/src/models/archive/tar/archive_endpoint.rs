use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{arg_effect, operand_effect, program_output_attrs};
use crate::word::Word;

use super::environment::tar_environment_read;

/// An archive name tar opens as a file. `/dev/fd/N` and `/proc/self/fd/N`
/// are ordinary names for a descriptor the caller already opened, so tar
/// writes or reads the archive through them like any other path; where that
/// descriptor leads is the shell's to say, not tar's. `--force-local` drops
/// the colon rule, making a `host:path` name a plain local file.
pub(super) fn local_tar_archive(value: &str, force_local: bool) -> bool {
    !value.is_empty()
        && value != "-"
        && (force_local || !value.contains(':'))
        && !matches!(value, "/dev/stdin" | "/dev/stdout" | "/dev/stderr")
}

/// GNU tar transfers an archive named `[user@]host:path` over a remote shell.
/// The colon must appear in the first path component, or the name is local.
pub(super) fn remote_archive_host(value: &str) -> Option<&str> {
    let (host, _) = value.split('/').next()?.split_once(':')?;
    let host = host.rsplit('@').next()?;
    (!host.is_empty()).then_some(host)
}

/// The archive endpoint of a remote archive name. GNU tar reaches it through
/// `--rsh-command` or `rmt`, so no transport scheme is claimed.
pub(super) fn remote_archive_endpoint(host: &str) -> ResourceExpr {
    ResourceExpr::Concrete {
        identity: ResourceIdentity::NetworkEndpoint {
            host: host.to_string(),
            scheme: None,
            port: None,
            path: None,
        },
    }
}

pub(super) struct TarArchiveEndpoint {
    pub(super) archive: Option<(u32, Word)>,
    pub(super) stdio_archive: bool,
    pub(super) remote_host: Option<String>,
    pub(super) unsupported_archive: bool,
}

/// With no archive operand, TAPE names the archive only when observed as a nonempty literal.
pub(super) fn resolve_tar_archive_endpoint(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    mut archive: Option<(u32, Word)>,
    force_local: bool,
    unknown: &mut Vec<(u32, String)>,
) -> TarArchiveEndpoint {
    // Without `--file`, tar takes the archive from TAPE before falling back
    // to a compiled default. Common builds set it to standard input (GNU
    // tar's DEFAULT_ARCHIVE is usually `-`; bsdtar reads stdin unless TAPE
    // is set), so an extraction reads standard input as a possible archive
    // (`extract.rs`, `value_flow.rs`'s ExtractStdoutDefaultArchive); the
    // build's choice and an unread TAPE stay a boundary.
    if archive.is_none() {
        tar_environment_read(builder, ctx, model_node, "TAPE");
        match ctx.environment_value("TAPE") {
            Some(ResourceExpr::Literal { value }) if !value.is_empty() => {
                archive = Some((0, Word::literal(value)));
            }
            _ => unknown.push((
                0,
                "tar archive selected by TAPE or a compiled default is unmodeled: \
                 standard input is read as a possible archive"
                    .into(),
            )),
        }
    }
    let stdio_archive = archive
        .as_ref()
        .is_some_and(|(_, w)| w.as_literal() == Some("-"));
    // `--force-local` makes a colon-bearing archive name a local file.
    let remote_host = (!force_local)
        .then(|| {
            archive
                .as_ref()
                .and_then(|(_, archive)| archive.as_literal())
                .and_then(remote_archive_host)
                .map(str::to_string)
        })
        .flatten();
    let unsupported_archive = remote_host.is_none()
        && archive.as_ref().is_some_and(|(_, archive)| {
            archive
                .as_literal()
                .is_some_and(|archive| !local_tar_archive(archive, force_local) && archive != "-")
        });
    if unsupported_archive {
        unknown.push((
            archive.as_ref().unwrap().0,
            "remote or empty archive is unmodeled".into(),
        ));
    }
    TarArchiveEndpoint {
        archive,
        stdio_archive,
        remote_host,
        unsupported_archive,
    }
}

/// A named archive read is a remote download or a local file read. Standard input has its own flow.
pub(super) fn emit_tar_archive_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    endpoint: &TarArchiveEndpoint,
) -> Option<u32> {
    if let Some((index, archive)) = &endpoint.archive {
        if let Some(host) = &endpoint.remote_host {
            arg_effect(
                builder,
                ctx,
                model_node,
                *index,
                "network.download",
                remote_archive_endpoint(host),
                Default::default(),
            )
        } else if !endpoint.stdio_archive && !endpoint.unsupported_archive {
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                archive,
                "filesystem.read",
                Default::default(),
            )
        } else {
            None
        }
    } else {
        None
    }
}

pub(super) fn emit_tar_archive_write(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    endpoint: &TarArchiveEndpoint,
) -> Option<u32> {
    let (index, archive) = endpoint.archive.as_ref()?;
    if let Some(host) = &endpoint.remote_host {
        arg_effect(
            builder,
            ctx,
            model_node,
            *index,
            "network.upload",
            remote_archive_endpoint(host),
            Default::default(),
        )
    } else if !endpoint.stdio_archive && !endpoint.unsupported_archive {
        operand_effect(
            builder,
            ctx,
            model_node,
            *index,
            archive,
            "filesystem.write",
            program_output_attrs(),
        )
    } else {
        None
    }
}
