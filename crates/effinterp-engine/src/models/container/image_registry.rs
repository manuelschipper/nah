use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef, ResourceExpr};

use super::container_options::scan_container_options;
use super::container_runtime;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::FlagSpec;
use crate::models::common::{Attrs, arg_effect};
use crate::nest::word_resource;
use crate::value::unresolved_resource;

/// Registry uploads select the tag values. Pulls and inspection use the image operands.
pub(super) fn model_image_registry_operation(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    verb_index: usize,
    operation: &str,
) {
    let spec = if operation == "network.download" {
        FlagSpec {
            allow_abbreviation: false,
            value_flags: &["--platform"],
            known_flags: &[
                "-a",
                "--all-tags",
                "-q",
                "--quiet",
                "--disable-content-trust",
            ],
        }
    } else {
        FlagSpec {
            allow_abbreviation: false,
            value_flags: &[
                "-t",
                "--tag",
                "-f",
                "--file",
                "--annotation",
                "--format",
                "--progress",
            ],
            known_flags: &["--raw", "--append", "--dry-run", "--prefer-index"],
        }
    };
    let parsed = scan_container_options(
        builder,
        model_node,
        &ctx.argv[verb_index..],
        verb_index,
        &spec,
    );
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    if !parsed.unknown_flags.is_empty() {
        if operation != "network.download"
            || container_runtime(ctx) != "docker"
            || parsed.operands.len() != 1
            || !parsed.unknown_flags.iter().all(|(index, name)| {
                name.starts_with("--")
                    && !matches!(name.as_str(), "--help" | "--platform")
                    && ctx.argv[*index as usize].as_literal().is_some()
            })
        {
            return;
        }
        builder.argument_rejection(
            model_node,
            "Docker pull rejects an unrecognized long option",
        );
    }
    // A dry run prints the manifest without publishing it.
    if operation == "network.upload" && parsed.has(&["--dry-run"]) {
        return;
    }
    let targets = if operation == "network.upload" {
        parsed.values_of(&["-t", "--tag"])
    } else {
        parsed.operands.clone()
    };
    if targets.is_empty() {
        arg_effect(
            builder,
            ctx,
            model_node,
            verb_index as u32,
            operation,
            unresolved_resource("network"),
            Attrs::new(),
        );
    } else {
        for (index, image) in targets {
            let resource = match image.as_literal().and_then(image_registry) {
                Some(endpoint) if operation == "network.download" => endpoint,
                _ => word_resource(image),
            };
            arg_effect(
                builder,
                ctx,
                model_node,
                index,
                operation,
                resource,
                Attrs::new(),
            );
        }
    }
}

/// The registry endpoint a literal image reference pulls from, when its first
/// component names a registry host the way the Docker reference grammar reads
/// one (with a `.` or a port, or `localhost`), as in `ghcr.io/org/app:1`. A
/// reference without one, such as `ubuntu:24.04`, pulls from the default
/// registry the daemon's configuration may change, and names none.
fn image_registry(image: &str) -> Option<ResourceExpr> {
    let (host, _) = image.split_once('/')?;
    (host.contains(['.', ':']) || host == "localhost")
        .then(|| crate::value::parse_url_endpoint(&format!("https://{image}")))
        .flatten()
        .map(|identity| ResourceExpr::Concrete { identity })
}
