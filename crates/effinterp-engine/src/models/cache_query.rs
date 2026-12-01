//! Cache query stdout is a separate claim from a command's ordinary effects.
//! A PATH certificate selects a file, not a package manager version.

use effinterp_proto::{Fact, ObservationOutcome, PathKind, ProvenanceRef, ResourceExpr};

use super::{InvocationCtx, common::known_environment_value, pkgmgr, sourceexec};
use crate::builder::{PlanBuilder, WrittenSource};
use crate::nest::SourceResolution;
use crate::program_roles::{ProgramRoleKind, folder_printer::prints_cache, program_role};
use crate::word::Word;

mod homebrew_cache;

/// The initial PATH available to cache resolvers, without binding a PATH
/// value in the general invocation environment.
pub(in crate::models) fn ambient_cache_path<'a>(ctx: &'a InvocationCtx<'_>) -> Option<&'a str> {
    let host = ctx.nest.host_environment_context()?;
    host.env
        .get("PATH")
        .map(String::as_str)
        .or(host.cache_query_path.as_deref())
}

/// Ask for PATH only for cache queries, leaving other model effects alone.
/// Owners with options classify their parsed operands against the same role.
pub(crate) fn is_cache_query(ctx: &InvocationCtx, program: &str) -> bool {
    if program_role(program, ProgramRoleKind::FolderPrinter)
        .is_none_or(|role| role.cache_arguments.is_empty())
    {
        return false;
    }
    match program {
        "npm" => pkgmgr::npm_cache::is_cache_query(ctx),
        "pip" | "pip3" => pkgmgr::pip_cache::is_cache_query(ctx, program),
        "uv" => pkgmgr::uv_cache::is_cache_query(ctx, program),
        "yarn" => pkgmgr::yarn_cache::is_cache_query(ctx, program),
        "pnpm" => pkgmgr::pnpm_store::is_cache_query(ctx, program),
        _ => literal_cache_query(ctx, program),
    }
}

/// Match a cache query's literal operands to its registered role.
pub(in crate::models) fn literal_cache_query(ctx: &InvocationCtx, program: &str) -> bool {
    ctx.argv[1..]
        .iter()
        .map(Word::as_literal)
        .collect::<Option<Vec<_>>>()
        .is_some_and(|args| prints_cache(program, &args))
}

/// The selected installation and its observation, not a version claim.
/// The resolver must establish any additional identity or settings it needs.
pub(crate) struct CacheQueryInstallation<'a> {
    /// The selected directory entry in the ambient PATH.
    pub entry: &'a str,
    /// The host-observed executable path, with its final link followed when known.
    pub path: &'a str,
    /// Provenance of the ordered PATH observations selecting this executable.
    pub certificate: ProvenanceRef,
    /// A readable launcher's source was selected instead of the basename
    /// model. Its owner must account for that source before claiming stdout.
    pub source_selected: bool,
}

/// What the PATH lookup of a cache query established, when the basename
/// model or the certified file runs. A search that ends in a boundary or
/// another launch makes no claim (`request_cache_settings`).
pub(crate) enum CacheQueryLookup<'a> {
    /// The search certified this installation.
    Certified(CacheQueryInstallation<'a>),
    /// No observation selected a file, so the basename model runs: the
    /// ambient PATH is unknown, or the search met no entry it could run.
    /// `launch` is the provenance of the launched name.
    Unobserved { launch: ProvenanceRef },
}

/// Whether a registered query runs in the ambient host search scope: the
/// call leaves PATH as the host has it, whether or not its value is known.
fn ambient_cache_query(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    program: &str,
    search_path: Option<&ResourceExpr>,
) -> bool {
    if !builder.is_host_realm() || ctx.argv[0].as_literal() != Some(program) {
        return false;
    }
    // The new owners depend on the effective configuration environment.
    // An explicitly launched shell can read startup files that change it;
    // their execution's environment effects are not yet fully established.
    // Do not extend the new stdout claims to those launches.
    if !matches!(program, "go" | "npm" | "brew") && builder.enclosed_by_launched_shell() {
        return false;
    }
    let Some(host) = ctx.nest.host_environment_context() else {
        return false;
    };
    let path_left_alone = match host.env.get("PATH") {
        Some(ambient) => {
            search_path.is_none_or(
                |value| matches!(value, ResourceExpr::Literal { value } if value == ambient),
            ) && matches!(ctx.environment_value("PATH"), Some(ResourceExpr::Literal { value }) if &value == ambient)
        }
        None => {
            search_path.is_none()
                && ctx.environment_value("PATH").is_none()
                && !ctx.nest.current_environment_unsets().contains("PATH")
        }
    };
    path_left_alone
        && !ctx.nest.environment_is_closed()
        && ctx.nest.injected_environment_node().is_none()
        && is_cache_query(ctx, program)
}

/// Ask for the ambient PATH as evidence for this query alone. The inner
/// value is absent while the scoped lookup is awaiting an answer; the outer
/// option is absent when the ordinary executable lookup applies.
pub(crate) fn cache_query_search_path(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    program: &str,
    node: ProvenanceRef,
    search_path: Option<&ResourceExpr>,
) -> Option<Option<ResourceExpr>> {
    if !ambient_cache_query(builder, ctx, program, search_path) {
        return None;
    }
    let host = ctx.nest.host_environment_context()?;
    if host.env.contains_key("PATH") || host.env_unset.contains("PATH") {
        return None;
    }
    if let Some(value) = host.cache_query_path.as_ref() {
        return Some(Some(ResourceExpr::Literal {
            value: value.clone(),
        }));
    }
    super::common::arg_effect(
        builder,
        ctx,
        node,
        0,
        "environment.read",
        ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::EnvironmentVariable {
                name: "PATH".into(),
            },
        },
        std::collections::BTreeMap::from([(
            "cache_query_path".into(),
            effinterp_proto::AttrValue::Bool(true),
        )]),
    );
    Some(None)
}

/// Request settings even if a pipeline's unresolved writes forbid executable
/// certification. A later observation round can establish both the output
/// and those writes; this request alone never proves the query's stdout.
pub(crate) fn request_cache_settings(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    program: &str,
    node: ProvenanceRef,
    search_path: Option<&ResourceExpr>,
) {
    if !ambient_cache_query(builder, ctx, program, search_path) {
        return;
    }
    if matches!(program, "go" | "npm") {
        known_environment_value(builder, ctx, node, "TMPDIR");
    }
    match program {
        "go" => sourceexec::go_build_cache::request_settings(builder, ctx, node),
        "npm" => pkgmgr::npm_cache::request_settings(builder, ctx, node),
        "brew" => homebrew_cache::request_settings(builder, ctx, node),
        "pip" | "pip3" => pkgmgr::pip_cache::request_settings(builder, ctx, node),
        "uv" => pkgmgr::uv_cache::request_settings(builder, ctx, node),
        "yarn" => pkgmgr::yarn_cache::request_settings(builder, ctx, node),
        "pnpm" => pkgmgr::pnpm_store::request_settings(builder, ctx, node),
        _ => {}
    }
}

/// Publish cache stdout for a query that runs with the host's own lookup.
/// A local PATH change is not evidence for the ambient installation.
///
/// Go and npm trust the launched name, as every basename model does, so an
/// unobserved lookup keeps their claim; an observed location vetoes it. The
/// other owners read settings from the installation and need it certified.
pub(crate) fn record_cache_query(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    program: &str,
    lookup: CacheQueryLookup<'_>,
    search_path: Option<&ResourceExpr>,
) {
    if !ambient_cache_query(builder, ctx, program, search_path) {
        return;
    }
    let folder = match lookup {
        // A readable launcher selected as source runs instead of the
        // basename model the claim describes.
        CacheQueryLookup::Certified(installation) if matches!(program, "go" | "npm") => {
            if installation.source_selected
                || observed_in_work_location(builder, ctx, &installation)
            {
                return;
            }
            basename_cache(builder, ctx, program, installation.certificate)
        }
        CacheQueryLookup::Unobserved { launch } if matches!(program, "go" | "npm") => {
            basename_cache(builder, ctx, program, launch)
        }
        CacheQueryLookup::Unobserved { launch } => {
            request_cache_settings(builder, ctx, program, launch, search_path);
            return;
        }
        CacheQueryLookup::Certified(installation) => match program {
            "brew" => homebrew_cache::printed_cache(builder, ctx, &installation),
            "pip" | "pip3" => pkgmgr::pip_cache::printed_cache(builder, ctx, &installation),
            "uv" => pkgmgr::uv_cache::printed_cache(builder, ctx, &installation),
            "yarn" => pkgmgr::yarn_cache::printed_cache(builder, ctx, &installation),
            "pnpm" => pkgmgr::pnpm_store::printed_cache(builder, ctx, &installation),
            _ => None,
        },
    };
    if let Some(folder) =
        folder.filter(|folder| folder.starts_with('/') && !folder.contains(['\n', '\r', '\0']))
    {
        builder.record_cache_directory(program, format!("{folder}\n"));
    }
}

/// The folder Go or npm prints, from settings alone: neither reads one
/// from where it is installed.
fn basename_cache(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    program: &str,
    node: ProvenanceRef,
) -> Option<String> {
    match program {
        "go" => sourceexec::go_build_cache::printed_cache(builder, ctx, node),
        "npm" => pkgmgr::npm_cache::printed_cache(builder, ctx, node),
        _ => None,
    }
}

/// Whether the observation places a certified executable, or a program it
/// runs such as pip's interpreter, inside the project or a temporary
/// directory, where work rather than an installation may have put it. The
/// observed entry and its followed target are compared by spelling: a
/// location the host does not answer for, such as an alias through a linked
/// directory, withdraws nothing.
pub(in crate::models) fn observed_in_work_location(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    installation: &CacheQueryInstallation<'_>,
) -> bool {
    use std::path::Path;
    let CacheQueryInstallation {
        entry,
        path,
        certificate,
        ..
    } = *installation;
    let inside = |directory: &str| {
        Path::new(directory).is_absolute()
            && [entry, path].into_iter().any(|name| {
                // macOS spells /tmp, /var and /etc also below /private.
                Path::new(name).starts_with(directory)
                    || name
                        .strip_prefix("/private")
                        .is_some_and(|name| Path::new(name).starts_with(directory))
            })
    };
    if ["/tmp", "/var/tmp", "/var/folders"].into_iter().any(inside)
        || ctx
            .nest
            .resolver
            .and_then(|resolver| resolver.source_project_root())
            .is_some_and(&inside)
    {
        return true;
    }
    // Use the host's temporary directory, not an assignment the call made.
    let Some(host) = ctx.nest.host_environment_context() else {
        return false;
    };
    match host.env.get("TMPDIR") {
        Some(value) => !value.is_empty() && inside(value),
        None => {
            if !host.env_unset.contains("TMPDIR") {
                known_environment_value(builder, ctx, certificate, "TMPDIR");
            }
            false
        }
    }
}

/// Only a path observation of absence, with no intervening mutation, proves
/// a settings file is missing. Unserved source bytes are not such evidence.
pub(in crate::models) fn setting_file_absent(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    path: &str,
) -> bool {
    matches!(builder.budget().observe_path(path), ObservationOutcome::Path(fact) if fact.kind == PathKind::Missing)
        && matches!(
            builder.written_source(path, |resource, path| {
                ctx.nest.source_mutation_may_alias(resource, path)
            }),
            WrittenSource::Host
        )
}

/// Settings bytes as the host and earlier writes leave them; Some(None)
/// proves absence, None means the settings are unknown.
pub(in crate::models) fn observed_setting_file(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    path: &str,
) -> Option<Option<String>> {
    match read_setting_file(builder, ctx, path, SettingFileLookup::Entry)? {
        ObservedSettingFile::Absent => Some(None),
        ObservedSettingFile::Text(source) => Some(Some(source)),
        ObservedSettingFile::Directory => None,
    }
}

/// A settings file's established contents or kind.
pub(in crate::models) enum ObservedSettingFile {
    Absent,
    Directory,
    Text(String),
}

enum SettingFileLookup {
    Entry,
    Followed,
}

/// Settings bytes or an established absence or directory after following
/// the final link. Yarn's configuration search distinguishes these kinds.
pub(in crate::models) fn observed_followed_setting_file(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    path: &str,
) -> Option<ObservedSettingFile> {
    read_setting_file(builder, ctx, path, SettingFileLookup::Followed)
}

fn read_setting_file(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    path: &str,
    lookup: SettingFileLookup,
) -> Option<ObservedSettingFile> {
    if let SourceResolution::Source { source, .. } =
        ctx.nest
            .resolve_data_file(builder, path, crate::SourceNamespace::Host)
    {
        return Some(ObservedSettingFile::Text(source));
    }
    match lookup {
        SettingFileLookup::Entry => {
            setting_file_absent(builder, ctx, path).then_some(ObservedSettingFile::Absent)
        }
        SettingFileLookup::Followed => {
            if !matches!(
                builder.written_source(path, |resource, path| {
                    ctx.nest.source_mutation_may_alias(resource, path)
                }),
                WrittenSource::Host
            ) {
                return None;
            }
            let ObservationOutcome::Path(fact) = builder.budget().observe_path(path) else {
                return None;
            };
            let kind = match (fact.kind, fact.followed) {
                (PathKind::Symlink, Fact::Known(target)) => *target.kind.known()?,
                (kind, _) => kind,
            };
            match kind {
                PathKind::Missing => Some(ObservedSettingFile::Absent),
                PathKind::Directory => Some(ObservedSettingFile::Directory),
                _ => None,
            }
        }
    }
}
