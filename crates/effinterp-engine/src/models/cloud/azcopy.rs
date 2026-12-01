use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_leading_pflag, scan_pflag};
use crate::models::common::{boundary, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

use super::cloud_coverage::declare_cloud_common;
use super::cloud_effects::{object_store_effect, symbolic_cloud};
use super::object_store_target::object_store_target;
use super::object_store_transfer::{object_store_dry_run_for, object_store_transfer_from_scan};

const ROOT_VALUES: &[&str] = &[
    "--cap-mbps",
    "--debug-skip-files",
    "--log-level",
    "--memory-profile",
    "--output-level",
    "--output-type",
    "--request-priority",
    "--retry-status-codes",
    "--trusted-microsoft-suffixes",
];

const ROOT_SWITCHES: &[&str] = &[
    "--await-continue",
    "--await-open",
    "--cancel-from-stdin",
    "--check-version",
    "--disable-telemetry",
    "--help",
    "--skip-version-check",
    "--version",
    "-h",
    "-v",
];

const SYNC_VALUES: &[&str] = &[
    "--block-size-mb",
    "--check-md5",
    "--compare-hash",
    "--cpk-by-name",
    "--delete-destination",
    "--exclude",
    "--exclude-attributes",
    "--exclude-path",
    "--exclude-pattern",
    "--exclude-regex",
    "--from-to",
    "--hardlinks",
    "--hash-meta-dir",
    "--include",
    "--include-attributes",
    "--include-pattern",
    "--include-regex",
    "--local-hash-storage-mode",
    "--posix-properties-style",
    "--put-blob-size-mb",
    "--trailing-dot",
];

const SYNC_SWITCHES: &[&str] = &[
    "--cpk-by-value",
    "--delete-destination-file",
    "--dry-run",
    "--follow-symlinks",
    "--force-if-read-only",
    "--include-directory-stub",
    "--include-root",
    "--mirror-mode",
    "--preserve-info",
    "--preserve-permissions",
    "--preserve-posix-properties",
    "--preserve-smb-info",
    "--preserve-smb-permissions",
    "--preserve-symlinks",
    "--put-md5",
    "--recursive",
    "--s2s-preserve-access-tier",
    "--s2s-preserve-blob-tags",
];

const COPY_VALUES: &[&str] = &[
    "--blob-tags",
    "--blob-type",
    "--block-blob-tier",
    "--block-size-mb",
    "--cache-control",
    "--check-md5",
    "--content-disposition",
    "--content-encoding",
    "--content-language",
    "--content-type",
    "--cpk-by-name",
    "--exclude",
    "--exclude-attributes",
    "--exclude-blob-type",
    "--exclude-container",
    "--exclude-path",
    "--exclude-pattern",
    "--exclude-regex",
    "--flush-threshold",
    "--from-to",
    "--hardlinks",
    "--include",
    "--include-after",
    "--include-attributes",
    "--include-before",
    "--include-path",
    "--include-pattern",
    "--include-regex",
    "--list-of-files",
    "--list-of-versions",
    "--metadata",
    "--overwrite",
    "--page-blob-tier",
    "--posix-properties-style",
    "--put-blob-size-mb",
    "--s2s-handle-invalid-metadata",
    "--trailing-dot",
];

const COPY_SWITCHES: &[&str] = &[
    "--as-subdir",
    "--backup",
    "--check-length",
    "--cpk-by-value",
    "--decompress",
    "--delete-destination-file",
    "--disable-auto-decoding",
    "--dry-run",
    "--follow-symlinks",
    "--force-if-read-only",
    "--include-directory-stub",
    "--no-guess-mime-type",
    "--preserve-info",
    "--preserve-last-modified-time",
    "--preserve-owner",
    "--preserve-permissions",
    "--preserve-posix-properties",
    "--preserve-smb-info",
    "--preserve-smb-permissions",
    "--put-md5",
    "--recursive",
    "--s2s-detect-source-changed",
    "--s2s-get-properties-in-backend",
    "--s2s-preserve-access-tier",
    "--s2s-preserve-blob-tags",
    "--s2s-preserve-properties",
];

const REMOVE_VALUES: &[&str] = &[
    "--cpk-by-name",
    "--delete-snapshots",
    "--exclude-path",
    "--exclude-pattern",
    "--from-to",
    "--include-after",
    "--include-before",
    "--include-path",
    "--include-pattern",
    "--list-of-files",
    "--list-of-versions",
    "--permanent-delete",
    "--trailing-dot",
];

const REMOVE_SWITCHES: &[&str] = &[
    "--cpk-by-value",
    "--dry-run",
    "--force-if-read-only",
    "--recursive",
];

/// AzCopy remove, copy, and sync select object store operands.
pub(super) struct AzcopyCommandModel;

impl CommandModel for AzcopyCommandModel {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "cloud/azcopy@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["azcopy"]
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        declare_cloud_common(builder, ctx, model_node, false);
        let argv = ctx.argv;
        let globals = scan_leading_pflag(
            argv,
            &FlagSpec {
                allow_abbreviation: false,
                value_flags: ROOT_VALUES,
                known_flags: ROOT_SWITCHES,
            },
        );
        if globals.pflag_proven_enabled(argv, &["--version", "-v"], false) {
            return;
        }
        let Some(&(command, verb)) = globals.operands.first() else {
            return;
        };
        let (values, switches) = match verb.as_literal() {
            Some("rm" | "remove") => (REMOVE_VALUES, REMOVE_SWITCHES),
            Some("cp" | "copy") => (COPY_VALUES, COPY_SWITCHES),
            Some("sync") => (SYNC_VALUES, SYNC_SWITCHES),
            Some("help") => return,
            _ => {
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNMODELED_SUBCOMMAND,
                    BoundaryClass::Unmodeled,
                    &["cloud", "network"],
                    "azcopy subcommand",
                );
                return;
            }
        };
        let value_flags = [ROOT_VALUES, values].concat();
        let known_flags = [ROOT_SWITCHES, switches].concat();
        let scanned = scan_pflag(
            argv,
            &FlagSpec {
                allow_abbreviation: false,
                value_flags: &value_flags,
                known_flags: &known_flags,
            },
        );
        if scanned.pflag_proven_enabled(argv, &["--help", "-h"], false) {
            return;
        }
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["cloud", "network"],
            &scanned.unknown_flags,
        );
        let targets = scanned
            .operands
            .iter()
            .copied()
            .filter(|(index, _)| *index > command);
        if scanned.pflag_proven_enabled(argv, &["--dry-run"], false) {
            object_store_dry_run_for(
                builder,
                ctx,
                model_node,
                targets,
                "azcopy --dry-run lists the operations without performing them",
            );
            return;
        }
        let recursive = scanned.pflag_value(argv, &["--recursive"]) == Some(true);
        if matches!(verb.as_literal(), Some("rm" | "remove")) {
            for (index, target) in targets {
                object_store_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    "cloud.object.delete",
                    object_store_target(target).unwrap_or_else(symbolic_cloud),
                    recursive,
                    false,
                    true,
                    Default::default(),
                );
            }
            return;
        }
        let sync = verb.as_literal() == Some("sync");
        let delete = sync
            && scanned
                .value_of(&["--delete-destination"])
                .and_then(Word::as_literal)
                .is_some_and(|value| {
                    value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("prompt")
                });
        // Even with --recursive=false, sync reads the top-level files.
        object_store_transfer_from_scan(
            builder,
            ctx,
            model_node,
            &scanned,
            command as usize + 1,
            delete,
            sync || recursive,
        );
    }
}
