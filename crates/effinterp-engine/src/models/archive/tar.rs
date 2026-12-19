//! GNU tar and bsdtar emit argument evidence first, then mode effects, value
//! flow, and command option effects.

use std::collections::BTreeSet;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, OsDialect,
    ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, fs_full_no_spawn, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx};
use crate::value::unresolved_resource;

mod archive_endpoint;
mod arguments;
mod command_options;
mod create;
mod creation_lists;
mod environment;
mod extract;
mod option_effects;
mod options;
mod value_flow;

use archive_endpoint::{
    emit_tar_archive_read, emit_tar_archive_write, resolve_tar_archive_endpoint,
};
use arguments::read_tar_arguments;
use command_options::emit_tar_command_options;
use create::emit_tar_creation;
use extract::emit_tar_extraction;
use value_flow::emit_tar_value_flow;

#[derive(Clone, Copy, PartialEq)]
enum TarMode {
    Create,
    Extract,
    List,
    Append,
    Update,
    Concatenate,
    Delete,
    Diff,
    TestLabel,
}

impl TarMode {
    fn name(self) -> &'static str {
        match self {
            Self::Create => "--create",
            Self::Extract => "--extract",
            Self::List => "--list",
            Self::Append => "--append",
            Self::Update => "--update",
            Self::Concatenate => "--concatenate",
            Self::Delete => "--delete",
            Self::Diff => "--diff",
            Self::TestLabel => "--test-label",
        }
    }

    fn writes_members(self) -> bool {
        matches!(
            self,
            Self::Create | Self::Append | Self::Update | Self::Concatenate
        )
    }
}

struct TarOptionEvidence {
    known: bool,
    understood: bool,
    exclusion_proofs: bool,
    implementation_unestablished: bool,
}

/// GNU tar and bsdtar share most of the command line. bsdtar ignores
/// TAR_OPTIONS, has no remote archives or command hooks beyond a compressor,
/// spells `-H` and `-L` as symlink-following flags, and reads `-I` as `-T`.
#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum TarDialect {
    #[default]
    Gnu,
    Bsd,
}

#[derive(Clone, Copy)]
pub(super) enum ExtractionScope {
    Children,
    Descendants,
}

pub(super) struct Tar(pub(super) TarDialect, pub(super) ExtractionScope);

impl CommandModel for Tar {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        match self.0 {
            TarDialect::Gnu => "gnu/tar@v1",
            TarDialect::Bsd => "libarchive/bsdtar@v1",
        }
    }

    fn command_names(&self) -> &'static [&'static str] {
        match self.0 {
            TarDialect::Gnu => &["tar"],
            TarDialect::Bsd => &["bsdtar"],
        }
    }

    fn keeps_unanswered_path_candidate(&self, _ctx: &InvocationCtx) -> bool {
        true
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let dialect = match ctx
            .argv
            .first()
            .and_then(|word| crate::exec::dispatch_program_name(word, ctx.os_dialect(builder)))
        {
            Some("gtar") => Some(TarDialect::Gnu),
            Some("bsdtar") => Some(TarDialect::Bsd),
            _ => selected_tar_dialect(builder, ctx),
        };
        let rejected = if let Some(dialect) = dialect {
            self.apply_dialect(builder, ctx, model_node, dialect, false)
        } else {
            if builder.is_host_realm()
                && ctx.argv.first().and_then(crate::word::Word::as_literal) == Some("tar")
            {
                // Ask the live observer for the inherited search path so the
                // next plan can use the normal executable lookup.
                environment::tar_environment_read(builder, ctx, model_node, "PATH");
            }
            let boundary = tar_option_gap(
                builder,
                ctx,
                model_node,
                0,
                "tar implementation is unestablished; GNU tar and bsdtar effects are possible",
            );
            // Each dialect states its writes and its own unmodeled options.
            builder.boundary_with_modeled_writes(boundary);
            let gnu = self.apply_dialect(builder, ctx, model_node, TarDialect::Gnu, true);
            let bsd = self.apply_dialect(builder, ctx, model_node, TarDialect::Bsd, true);
            // An option understood by either parser is a possible reading.
            let bsd = bsd.into_iter().collect::<BTreeSet<_>>();
            gnu.into_iter()
                .filter(|option| bsd.contains(option))
                .collect()
        };
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &rejected);
    }
}

fn selected_tar_dialect(builder: &PlanBuilder, ctx: &InvocationCtx) -> Option<TarDialect> {
    if !builder.is_host_realm() {
        return None;
    }
    let path = builder
        .certified_executable
        .as_deref()
        .or_else(|| ctx.argv.first()?.as_literal())?;
    if builder.certified_executable.is_some() {
        if path.ends_with("/gnubin/tar") || path.ends_with("/gtar") {
            return Some(TarDialect::Gnu);
        }
        if path.ends_with("/bsdtar") {
            return Some(TarDialect::Bsd);
        }
    }
    match (ctx.os_dialect(builder), path) {
        (OsDialect::Macos, path) if effinterp_proto::homebrew_gnu_tar_prefix(path).is_some() => {
            Some(TarDialect::Gnu)
        }
        (OsDialect::Macos, "/usr/bin/tar") => Some(TarDialect::Bsd),
        (OsDialect::Linux, "/usr/bin/tar" | "/bin/tar") => Some(TarDialect::Gnu),
        (OsDialect::Windows, path)
            if {
                let path = path.replace('\\', "/");
                // Model argv may have had the executable suffix removed.
                path.eq_ignore_ascii_case("C:/Windows/System32/tar.exe")
                    || path.eq_ignore_ascii_case("C:/Windows/System32/tar")
            } =>
        {
            Some(TarDialect::Bsd)
        }
        _ => None,
    }
}

impl Tar {
    fn apply_dialect(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        dialect: TarDialect,
        implementation_unestablished: bool,
    ) -> Vec<(u32, String)> {
        let Some(mut arguments) = read_tar_arguments(builder, ctx, model_node, dialect) else {
            fs_full_no_spawn(builder);
            builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
            return Vec::new();
        };
        if dialect == TarDialect::Gnu {
            record_tar_locale_matches(builder, ctx, model_node, &arguments);
        }
        if !arguments.includes.is_empty()
            && (arguments.mode != Some(TarMode::Extract)
                || arguments
                    .includes
                    .iter()
                    .any(|word| word.as_literal().is_none()))
        {
            arguments.limit_selection("--include");
        }
        let Some(mode) = arguments.mode else {
            arguments.emit_option_files(builder, ctx, model_node);
            fs_full_no_spawn(builder);
            builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &["filesystem"],
                &arguments.unknown,
            );
            return arguments.rejected;
        };
        // GNU run-time extraction sends member data to stdout first, then
        // considers --to-command only if stdout was not selected.
        if mode == TarMode::Extract && !arguments.to_stdout {
            arguments.binding_shape_known &= arguments.command_options.to_command.is_none();
        } else {
            arguments.command_options.to_command = None;
        }
        // Which members an extraction writes depends on its options, not on
        // where its archive comes from.
        let options_known = arguments.unknown.is_empty() && arguments.selection_known;
        // `/dev/stdin`, `/dev/fd/0` and `/proc/self/fd/0` open tar's own
        // standard input, the stream `-` names, for a mode that only reads
        // its archive.
        let proc_filesystem = builder.proc_filesystem_here();
        let reads_archive_only = matches!(
            mode,
            TarMode::Extract | TarMode::List | TarMode::Diff | TarMode::TestLabel
        );
        let mut archives =
            std::mem::take(&mut arguments.archives)
                .into_iter()
                .map(|(index, archive)| {
                    let opens_stdin = archive.as_literal().is_some_and(|archive| {
                        crate::process_paths::names_stdin_descriptor(archive, proc_filesystem)
                    });
                    if reads_archive_only && opens_stdin {
                        (index, crate::word::Word::literal("-"))
                    } else {
                        (index, archive)
                    }
                });
        // GNU opens the first archive and advances through the remaining
        // names if a new volume is needed.
        let endpoint = resolve_tar_archive_endpoint(
            builder,
            ctx,
            model_node,
            archives.next(),
            arguments.force_local,
            &mut arguments.unknown,
        );
        let later_volumes = archives
            .map(|archive| {
                resolve_tar_archive_endpoint(
                    builder,
                    ctx,
                    model_node,
                    Some(archive),
                    arguments.force_local,
                    &mut arguments.unknown,
                )
            })
            .collect::<Vec<_>>();
        arguments.multi_volume |= !later_volumes.is_empty();

        // Suppressing an observed symlink's content read is only sound when
        // every effective option is understood: an unrecoverable TAR_OPTIONS
        // value or a symbolic argv word could carry a dereference flag (`-h`,
        // `-L`, `--dereference`) we never saw, so keep the conservative read
        // and its flow in that case.
        let options_understood = arguments.unknown.is_empty()
            && arguments
                .args
                .iter()
                .all(|(_, word)| word.as_literal().is_some());
        // GNU tar's default exclusion matching proves a member is dropped only
        // over a literal command line whose every option was read: an unread or
        // symbolic option, such as `--anchored`, `--no-wildcards` or
        // `--ignore-case`, may change how patterns match, and bsdtar's matching
        // is not modeled.
        let options = TarOptionEvidence {
            known: options_known,
            understood: options_understood,
            exclusion_proofs: dialect == TarDialect::Gnu
                && arguments.matching_known
                && options_understood,
            implementation_unestablished,
        };

        arguments.emit_option_files(builder, ctx, model_node);
        let (source_effects, archive_effect, narrowed_effect, unresolved_member_lists) = match mode
        {
            mode if mode.writes_members() => {
                if mode != TarMode::Create {
                    emit_tar_archive_read(builder, ctx, model_node, &endpoint);
                }
                let effects =
                    emit_tar_creation(builder, ctx, model_node, &arguments, &endpoint, &options);
                if arguments.verify && mode == TarMode::Create {
                    emit_tar_archive_read(builder, ctx, model_node, &endpoint);
                }
                effects
            }
            TarMode::Extract => {
                let (archive_effect, narrowed_effect) = emit_tar_extraction(
                    builder,
                    ctx,
                    model_node,
                    &mut arguments,
                    &endpoint,
                    &options,
                    self.1,
                );
                (
                    Vec::new(),
                    archive_effect,
                    narrowed_effect,
                    !arguments.member_lists.is_empty(),
                )
            }
            mode => {
                emit_tar_archive_read(builder, ctx, model_node, &endpoint);
                match mode {
                    TarMode::Delete => {
                        emit_tar_archive_write(builder, ctx, model_node, &endpoint);
                    }
                    // Comparison also reads disk paths selected by archive members.
                    TarMode::Diff => arguments.limit(mode.name()),
                    _ => {}
                }
                (Vec::new(), None, false, !arguments.member_lists.is_empty())
            }
        };
        for volume in &later_volumes {
            if mode != TarMode::Create {
                emit_tar_archive_read(builder, ctx, model_node, volume);
            }
            if mode.writes_members() || mode == TarMode::Delete {
                emit_tar_archive_write(builder, ctx, model_node, volume);
            }
        }

        emit_tar_value_flow(
            builder,
            ctx,
            model_node,
            &arguments,
            &endpoint,
            &source_effects,
            archive_effect,
        );

        fs_full_no_spawn(builder);
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
        if unresolved_member_lists {
            let boundary = Boundary {
                    reason: BoundaryReason::INPUT_DETERMINED_ARGUMENTS,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: Some(unresolved_resource("filesystem")),
                    callee: None,
                    domains: vec![Domain::new("filesystem")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some("tar --files-from/-T (bsdtar also -I) selects member paths from an unresolved file list".into()),
            };
            if mode == TarMode::Create && options.understood && !arguments.remove_files {
                // An unresolved selection affects the member reads. The
                // archive write has its own effect and does not come from -T.
                builder.boundary_with_modeled_writes(boundary);
            } else {
                builder.boundary_with_coverage(boundary, CoverageLevel::Partial);
            }
        }

        if matches!(mode, TarMode::Update | TarMode::Concatenate) {
            arguments.limit(mode.name());
        }
        if arguments.volume_label && mode != TarMode::Create {
            arguments.limit("--label/-V");
        }
        if arguments.absolute_names
            && mode == TarMode::Extract
            && (dialect == TarDialect::Bsd
                || !narrowed_effect
                || !arguments.member_lists.is_empty())
        {
            arguments.limit(if dialect == TarDialect::Bsd {
                "--absolute-paths/-P"
            } else {
                "--absolute-names/-P"
            });
        }
        for name in &arguments.limits {
            // Creation recovers these records itself. An unknown list already
            // has a boundary, so its delimiters add no separate limitation.
            if mode.writes_members()
                && matches!(
                    name.as_str(),
                    "--null"
                        | "--no-null"
                        | "--unquote"
                        | "--no-unquote"
                        | "--verbatim-files-from"
                        | "--no-verbatim-files-from"
                )
            {
                continue;
            }
            tar_option_boundary(
                builder,
                ctx,
                model_node,
                0,
                &format!("tar effects of {name} are only partially modeled"),
            );
        }
        emit_tar_command_options(
            builder,
            ctx,
            model_node,
            mode,
            dialect,
            std::iter::once(&endpoint).chain(&later_volumes),
            arguments.command_options,
        );

        if narrowed_effect
            && (!arguments.excludes.is_empty() || !arguments.exclude_lists.is_empty())
        {
            builder.boundary(Boundary {
                reason: BoundaryReason::MODEL_COVERAGE,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem")],
                provenance: vec![model_node],
                limit: None,
                detail: Some(
                    "tar --exclude or --exclude-from may drop members below the ones it removes or extracts".into(),
                ),
            });
        }
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &arguments.unknown);
        arguments.rejected
    }
}

fn tar_option_boundary(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    detail: &str,
) {
    let gap = tar_option_gap(builder, ctx, model_node, index, detail);
    builder.boundary(gap);
}

fn tar_option_gap(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    detail: &str,
) -> Boundary {
    let argument = arg_node(builder, ctx, index);
    Boundary {
        reason: BoundaryReason::MODEL_COVERAGE,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("filesystem")],
        provenance: vec![argument, model_node],
        limit: None,
        detail: Some(detail.into()),
    }
}

/// The options controlling exclusions are positional: use the captured
/// ArchivePattern at each exclusion, not the last --ignore-case switch.
fn record_tar_locale_matches(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    arguments: &arguments::TarArguments,
) {
    use crate::locale_match::{
        LocaleCategory, bracket_locale_categories, record_invocation_locale_match,
    };
    for (index, pattern) in &arguments.creation_excludes {
        if pattern.ignore_case {
            record_invocation_locale_match(
                builder,
                ctx,
                model_node,
                *index,
                "tar_ignore_case",
                LocaleCategory::CharacterType,
            );
        }
        if pattern.wildcards {
            for category in bracket_locale_categories(&pattern.text) {
                record_invocation_locale_match(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    category.bracket_match_kind(),
                    category,
                );
            }
        }
    }
    for ((index, _), pattern) in arguments
        .exclude_lists
        .iter()
        .zip(&arguments.creation_exclude_lists)
    {
        if pattern.ignore_case {
            record_invocation_locale_match(
                builder,
                ctx,
                model_node,
                *index,
                "tar_ignore_case",
                LocaleCategory::CharacterType,
            );
        }
    }
    if matches!(arguments.mode, Some(TarMode::Extract | TarMode::List)) {
        for (index, word, _, _) in &arguments.operands {
            if arguments
                .matching
                .as_ref()
                .is_some_and(|pattern| pattern.ignore_case)
            {
                record_invocation_locale_match(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    "tar_ignore_case",
                    LocaleCategory::CharacterType,
                );
            }
            if arguments.wildcards
                && let Some(pattern) = word.as_literal()
            {
                for category in bracket_locale_categories(pattern) {
                    record_invocation_locale_match(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        category.bracket_match_kind(),
                        category,
                    );
                }
            }
        }
    }
}
