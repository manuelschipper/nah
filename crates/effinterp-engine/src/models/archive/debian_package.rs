//! Debian binary packages as archives: `dpkg-deb` and the archive actions
//! `dpkg` hands to it. A `.deb` is an `ar` archive holding `control.tar` and
//! `data.tar`; extracting it writes the package's files below a directory,
//! with the same evidence as `unzip` and `tar` (the archive read, the
//! directory-wide write of its members, and the transfer between them).
//!
//! Unsupported: `dpkg-deb --build`, and every `dpkg` action other than the
//! ones it passes to `dpkg-deb` (installs, removals, queries). They keep an
//! unmodeled-subcommand boundary.

use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, Scanned, scan_options_first};
use crate::models::common::{boundary, fs_full_no_spawn, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

use super::extraction::{emit_archive_read_to_stdout, emit_whole_archive_extraction};

/// `dpkg-deb`, which reads and unpacks Debian binary packages.
pub(super) struct DpkgDeb;

/// `dpkg`, modeled only for the package archive actions it runs `dpkg-deb`
/// for (dpkg(1), "dpkg-deb actions").
pub(super) struct Dpkg;

/// What one `dpkg-deb` action does with its package operand.
#[derive(Clone, Copy)]
enum DebAction {
    /// `-x`, `-X` and `-R` unpack the filesystem tree (and with `-R` the
    /// control members) below the directory operand.
    Extract,
    /// `-e` unpacks the control members below the directory operand, or
    /// `./DEBIAN` without one.
    Control,
    /// `--fsys-tarfile` and `--ctrl-tarfile` print one member tar stream.
    Tarfile,
    /// `-I` prints control members or a summary of the package.
    Info,
    /// `-c`, `-f` and `-W` print a listing or control fields.
    Listing,
    /// `-b` builds a package from a directory: unmodeled.
    Build,
    /// `--help` and `--version` print and exit.
    Informational,
}

/// dpkg-deb(1)'s options, by the action each selects or `None` for an option
/// that selects none.
fn dpkg_deb_action(flag: &str) -> Option<DebAction> {
    match flag {
        "-x" | "--extract" | "-X" | "--vextract" | "-R" | "--raw-extract" => {
            Some(DebAction::Extract)
        }
        "-e" | "--control" => Some(DebAction::Control),
        "--fsys-tarfile" | "--ctrl-tarfile" => Some(DebAction::Tarfile),
        "-I" | "--info" => Some(DebAction::Info),
        "-c" | "--contents" | "-f" | "--field" | "-W" | "--show" => Some(DebAction::Listing),
        "-b" | "--build" => Some(DebAction::Build),
        "-?" | "--help" | "--version" => Some(DebAction::Informational),
        _ => None,
    }
}

/// dpkg's option parser stops at the first operand and takes no abbreviated
/// long option (`dpkg_options_parse` in dpkg's lib/dpkg/options.c).
const DPKG_DEB_OPTIONS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--showformat",
        "-z",
        "-Z",
        "-S",
        "--deb-format",
        "--threads-max",
    ],
    known_flags: &[
        "-x",
        "--extract",
        "-X",
        "--vextract",
        "-R",
        "--raw-extract",
        "-e",
        "--control",
        "--fsys-tarfile",
        "--ctrl-tarfile",
        "-I",
        "--info",
        "-c",
        "--contents",
        "-f",
        "--field",
        "-W",
        "--show",
        "-b",
        "--build",
        "-?",
        "--help",
        "--version",
        "-v",
        "--verbose",
        "-D",
        "--debug",
        "--nocheck",
        "--root-owner-group",
        "--uniform-compression",
        "--no-uniform-compression",
    ],
};

/// The dpkg options a run of its `dpkg-deb` actions may carry. `dpkg` runs
/// `dpkg-deb --ACTION -- OPERANDS...` with the operands left after its own
/// options, so only its actions and operands reach `dpkg-deb`. In `dpkg`,
/// `-R` is `--recursive`, not `--raw-extract`, and `-D` takes a value.
const DPKG_OPTIONS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--admindir",
        "--instdir",
        "--root",
        "--log",
        "--status-fd",
        "--status-logger",
        "--path-exclude",
        "--path-include",
        "--pre-invoke",
        "--post-invoke",
        "--ignore-depends",
        "--abort-after",
        "-D",
        "--debug",
    ],
    known_flags: &[
        "-x",
        "--extract",
        "-X",
        "--vextract",
        "-e",
        "--control",
        "--fsys-tarfile",
        "--ctrl-tarfile",
        "-I",
        "--info",
        "-c",
        "--contents",
        "-f",
        "--field",
        "-b",
        "--build",
        "-?",
        "--help",
        "--version",
        "-R",
        "--recursive",
        "-G",
        "--refuse-downgrade",
        "-E",
        "--skip-same-version",
        "-O",
        "--selected-only",
        "-B",
        "--auto-deconfigure",
        "--no-act",
        "--dry-run",
        "--simulate",
        "--no-debsig",
        "--no-triggers",
        "--triggers",
        "--no-pager",
    ],
};

/// The action options `dpkg` runs `dpkg-deb` for.
fn dpkg_backend_action(flag: &str) -> Option<DebAction> {
    match flag {
        "-R" | "--recursive" => None,
        "-?" | "--help" | "--version" => Some(DebAction::Informational),
        flag => dpkg_deb_action(flag),
    }
}

/// The one action an option scan selects, with the option's argv position.
/// dpkg rejects a second action ("conflicting actions") and a run with none.
fn selected_action(
    scanned: &Scanned<'_>,
    action_of: fn(&str) -> Option<DebAction>,
) -> Result<Option<(u32, DebAction)>, ()> {
    let mut actions = scanned
        .flags
        .iter()
        .filter_map(|flag| action_of(flag.name).map(|action| (flag.index, action)));
    let first = actions.next();
    match actions.next() {
        Some(_) => Err(()),
        None => Ok(first),
    }
}

impl CommandModel for DpkgDeb {
    fn id(&self) -> &'static str {
        "debian/dpkg-deb@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["dpkg-deb"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let scanned = scan_options_first(ctx.argv, &DPKG_DEB_OPTIONS);
        apply_package_action(
            builder,
            ctx,
            model_node,
            &scanned,
            selected_action(&scanned, dpkg_deb_action),
            "dpkg-deb",
        );
    }
}

impl CommandModel for Dpkg {
    fn id(&self) -> &'static str {
        "debian/dpkg@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["dpkg"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let scanned = scan_options_first(ctx.argv, &DPKG_OPTIONS);
        let action = selected_action(&scanned, dpkg_backend_action);
        if matches!(action, Ok(None)) {
            // An install, removal or query runs maintainer scripts or reads
            // the package database: none of it is modeled here.
            boundary(
                builder,
                model_node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                BoundaryClass::Unmodeled,
                self.domains(),
                "dpkg actions other than the dpkg-deb archive actions are unmodeled",
            );
            return;
        }
        apply_package_action(builder, ctx, model_node, &scanned, action, "dpkg");
    }
}

/// The effects of one package archive action over its operands.
fn apply_package_action(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    scanned: &Scanned<'_>,
    action: Result<Option<(u32, DebAction)>, ()>,
    program: &str,
) {
    let domains = &["filesystem", "process"];
    let operands = scanned
        .operands
        .iter()
        .map(|(index, word)| (*index, *word))
        .collect::<Vec<(u32, &Word)>>();
    let Ok(Some((action_index, action))) = action else {
        builder.argument_rejection(
            model_node,
            &format!("{program} needs exactly one action option"),
        );
        unrecognized_arguments_boundary(builder, model_node, domains, &scanned.unknown_flags);
        fs_full_no_spawn(builder);
        return;
    };
    match (action, operands.as_slice()) {
        (DebAction::Informational, _) => {}
        (DebAction::Extract, [archive, directory]) => emit_whole_archive_extraction(
            builder,
            ctx,
            model_node,
            *archive,
            *directory,
            false,
            Default::default(),
        ),
        (DebAction::Control, [archive, directory]) => emit_whole_archive_extraction(
            builder,
            ctx,
            model_node,
            *archive,
            *directory,
            false,
            Default::default(),
        ),
        (DebAction::Control, [archive]) => emit_whole_archive_extraction(
            builder,
            ctx,
            model_node,
            *archive,
            (action_index, &Word::literal("DEBIAN")),
            false,
            Default::default(),
        ),
        (DebAction::Tarfile, [archive]) => {
            emit_archive_read_to_stdout(builder, ctx, model_node, *archive, Some("deb"));
        }
        (DebAction::Info, [archive, ..]) => {
            emit_archive_read_to_stdout(builder, ctx, model_node, *archive, Some("deb"));
        }
        (DebAction::Listing, [archive, ..]) => {
            emit_archive_read_to_stdout(builder, ctx, model_node, *archive, None);
        }
        (DebAction::Build, _) => {
            boundary(
                builder,
                model_node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                BoundaryClass::Unmodeled,
                domains,
                &format!("{program} --build is unmodeled"),
            );
        }
        _ => builder.argument_rejection(
            model_node,
            &format!("{program} rejects this number of operands for its action"),
        ),
    }
    unrecognized_arguments_boundary(builder, model_node, domains, &scanned.unknown_flags);
    fs_full_no_spawn(builder);
}
