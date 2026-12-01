use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{
    boundary, environment_boundary, fs_arg_effect, program_input_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};

use super::cloud_effects::{object_store_effect, symbolic_cloud};
use super::object_store_target::object_store_target;

const S3CMD_SPEC: FlagSpec = FlagSpec {
    allow_abbreviation: true,
    value_flags: &[
        "-c",
        "--config",
        "--access_key",
        "--secret_key",
        "--access_token",
        "--upload-id",
        "--acl-grant",
        "--acl-revoke",
        "-D",
        "--restore-days",
        "--restore-priority",
        "--max-delete",
        "--limit",
        "--add-destination",
        "--exclude",
        "--exclude-from",
        "--rexclude",
        "--rexclude-from",
        "--include",
        "--include-from",
        "--rinclude",
        "--rinclude-from",
        "--files-from",
        "--region",
        "--bucket-location",
        "--host",
        "--host-bucket",
        "--storage-class",
        "--access-logging-target-prefix",
        "--default-mime-type",
        "-m",
        "--mime-type",
        "--add-header",
        "--remove-header",
        "--server-side-encryption-kms-id",
        "--encoding",
        "--add-encoding-exts",
        "--multipart-chunk-size-mb",
        "--ws-index",
        "--ws-error",
        "--expiry-date",
        "--expiry-days",
        "--expiry-prefix",
        "--cf-add-cname",
        "--cf-remove-cname",
        "--cf-comment",
        "--cf-default-root-object",
        "--cache-file",
        "--ca-certs",
        "--ssl-cert",
        "--ssl-key",
        "--limit-rate",
        "--max-retries",
        "--content-disposition",
        "--content-type",
    ],
    known_flags: &[
        "-h",
        "--help",
        "--configure",
        "--dump-config",
        "-n",
        "--dry-run",
        "-s",
        "--ssl",
        "--no-ssl",
        "-e",
        "--encrypt",
        "--no-encrypt",
        "-f",
        "--force",
        "--continue",
        "--continue-put",
        "--skip-existing",
        "-r",
        "--recursive",
        "--check-md5",
        "--no-check-md5",
        "-P",
        "--acl-public",
        "--acl-private",
        "--delete-removed",
        "--no-delete-removed",
        "--delete-after",
        "--delay-updates",
        "--delete-after-fetch",
        "-p",
        "--preserve",
        "--no-preserve",
        "--keep-dirs",
        "--reduced-redundancy",
        "--rr",
        "--no-reduced-redundancy",
        "--no-rr",
        "--no-access-logging",
        "-M",
        "--guess-mime-type",
        "--no-guess-mime-type",
        "--no-mime-magic",
        "--server-side-encryption",
        "--verbatim",
        "--disable-multipart",
        "--list-md5",
        "--list-allow-unordered",
        "-H",
        "--human-readable-sizes",
        "--skip-destination-validation",
        "--progress",
        "--no-progress",
        "--stats",
        "--enable",
        "--disable",
        "--cf-invalidate",
        "--cf-invalidate-default-index",
        "--cf-no-invalidate-default-index-root",
        "-v",
        "--verbose",
        "-d",
        "--debug",
        "--version",
        "-F",
        "--follow-symlinks",
        "-q",
        "--quiet",
        "--check-certificate",
        "--no-check-certificate",
        "--check-hostname",
        "--no-check-hostname",
        "--signature-v2",
        "--no-connection-pooling",
        "--requester-pays",
        "-l",
        "--long-listing",
        "--stop-on-error",
    ],
};

/// s3cmd delete recognizes literal S3 targets and leaves unreviewed options partial.
pub(super) struct S3cmdCommandModel;

impl CommandModel for S3cmdCommandModel {
    fn domains(&self) -> &'static [&'static str] {
        &["cloud", "filesystem", "network", "process"]
    }

    fn id(&self) -> &'static str {
        "s3tools/s3cmd@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["s3cmd"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        let scanned = scan(ctx.argv, &S3CMD_SPEC);
        let switch = |names: &[&str]| {
            scanned.flags.iter().any(|flag| {
                names.contains(&flag.name)
                    && scanned
                        .unknown_flags
                        .binary_search_by_key(&flag.index, |(i, _)| *i)
                        .is_err()
                    && ctx.argv[flag.index as usize]
                        .as_literal()
                        .is_some_and(|word| !word.contains('='))
            })
        };
        if switch(&["-h", "--help", "--version", "--dump-config", "--configure"]) {
            return;
        }
        let [(.., command), targets @ ..] = scanned.operands.as_slice() else {
            return;
        };
        if !matches!(command.as_literal(), Some("del" | "rm")) || targets.is_empty() {
            boundary(
                builder,
                node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                self.domains(),
                "s3cmd deletion arguments are outside the reviewed grammar",
            );
            return;
        }
        unrecognized_arguments_boundary(builder, node, self.domains(), &scanned.unknown_flags);
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
        let config = scanned
            .flags
            .iter()
            .rev()
            .find(|flag| matches!(flag.name, "-c" | "--config"));
        let config_resource = config.and_then(|config| {
            let word = config.value.as_ref()?;
            let resource = ctx.resolve_fs_word(word);
            fs_arg_effect(
                builder,
                ctx,
                node,
                config.value_index.unwrap_or(config.index),
                word,
                "filesystem.read",
                resource.clone(),
                program_input_attrs(),
            );
            Some(resource)
        });
        builder.boundary_with_coverage(
            Boundary {
                reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                affected_resource: config_resource,
                callee: None,
                domains: vec![
                    Domain::new("filesystem"),
                    Domain::new("cloud"),
                    Domain::new("network"),
                ],
                provenance: vec![node],
                limit: None,
                detail: Some("s3cmd endpoint and credentials require runtime configuration".into()),
            },
            CoverageLevel::Partial,
        );
        if switch(&["-n", "--dry-run"]) {
            environment_boundary(
                builder,
                node,
                BoundaryReason::REVIEWED_COMMAND_SURFACE,
                BoundaryClass::Unmodeled,
                &["cloud", "network"],
                "s3cmd dry-run performs no permanent changes",
            );
            return;
        }
        for &(index, word) in targets {
            object_store_effect(
                builder,
                ctx,
                node,
                index,
                "cloud.object.delete",
                object_store_target(word).unwrap_or_else(symbolic_cloud),
                switch(&["-r", "--recursive"]),
                false,
                true,
                Default::default(),
            );
        }
    }
}
