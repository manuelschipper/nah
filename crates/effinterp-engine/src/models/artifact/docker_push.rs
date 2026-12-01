use effinterp_proto::{
    ArtifactEcosystem, ArtifactReference, Boundary, BoundaryClass, BoundaryReason, BoundaryScope,
    Domain, ProvenanceRef, ResourceExpr,
};

use super::artifact_effects::{
    artifact_boundary, artifact_resource, emit_artifact_mutation, literal_artifact_field,
    unresolved_artifact,
};
use super::artifact_options::artifact_options;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, reviewed_source_node};
use crate::models::container::split_word_once;
use crate::nest::word_resource;

/// Model Docker push of a single image tag or all tags of one repository.
pub(in crate::models) fn docker_push(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    start: usize,
) {
    let node = reviewed_source_node(
        builder,
        ctx,
        node,
        "docker/image-push@2026-09-09:https://docs.docker.com/reference/cli/docker/image/push/;https://docs.docker.com/reference/cli/docker/image/tag/;https://github.com/distribution/reference/blob/v0.6.0/normalize.go",
    );
    if ctx.argv[0].as_literal() != Some("docker")
        || !((start == 2 && ctx.argv[1].as_literal() == Some("push"))
            || (start == 3
                && ctx.argv[1].as_literal() == Some("image")
                && ctx.argv[2].as_literal() == Some("push")))
    {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::MODEL_COVERAGE,
            "podman publication and Docker global publication options are unmodeled",
        );
        return;
    }
    let parsed = artifact_options(
        ctx,
        start,
        &["--quiet", "--all-tags"],
        &[],
        &[("-q", "--quiet"), ("-a", "--all-tags")],
    );
    if parsed.invalid || parsed.operands.len() != 1 {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::MODEL_COVERAGE,
            "Docker push requires one image and reviewed options",
        );
        return;
    }
    let index = parsed.operands[0];
    let image = &ctx.argv[index];
    let (endpoint, repository) = if let Some((first, rest)) = split_word_once(image, '/') {
        match first.as_literal() {
            Some("index.docker.io") => (literal_artifact_field("docker.io"), rest),
            Some(v) if v.contains(['.', ':']) || v == "localhost" || v != v.to_lowercase() => {
                (word_resource(&first), rest)
            }
            Some(_) => (literal_artifact_field("docker.io"), image.clone()),
            // A symbolic first component can be a registry or a namespace.
            None => (unresolved_artifact(), rest),
        }
    } else if image.as_literal().is_some() {
        (literal_artifact_field("docker.io"), image.clone())
    } else {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::MODEL_COVERAGE,
            "symbolic image may contain a registry endpoint",
        );
        (unresolved_artifact(), image.clone())
    };
    let (name, reference) = if let Some((name, digest)) = split_word_once(&repository, '@') {
        (
            name,
            ArtifactReference::Digest {
                value: word_resource(&digest),
            },
        )
    } else if let Some((name, tag)) = split_word_once(&repository, ':') {
        (
            name,
            ArtifactReference::Tag {
                value: word_resource(&tag),
            },
        )
    } else {
        (
            repository,
            ArtifactReference::Tag {
                value: if image.as_literal().is_some() {
                    literal_artifact_field("latest")
                } else {
                    unresolved_artifact()
                },
            },
        )
    };
    if matches!(reference, ArtifactReference::Digest { .. }) {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::MODEL_COVERAGE,
            "Docker publication by digest is outside the reviewed tag publication surface",
        );
        return;
    }
    let mut name = if matches!(endpoint, ResourceExpr::Unresolved { .. }) {
        unresolved_artifact()
    } else {
        word_resource(&name)
    };
    if endpoint == literal_artifact_field("docker.io")
        && let ResourceExpr::Literal { value } = &mut name
        && !value.contains('/')
    {
        *value = format!("library/{value}");
    }
    if matches!(&name, ResourceExpr::Literal { value } if value.is_empty() || value != &value.to_lowercase() || value.contains([' ', '@', ':']) || value.split('/').any(str::is_empty))
        || reference
            .value()
            .is_some_and(|v| matches!(v, ResourceExpr::Literal { value } if value.is_empty()))
    {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::MODEL_COVERAGE,
            "invalid Docker image reference",
        );
        return;
    }
    if parsed.boolean("--all-tags")
        && (split_word_once(image, '@').is_some()
            || image.as_literal().is_some_and(|image| {
                image
                    .rsplit('/')
                    .next()
                    .is_some_and(|last| last.contains(':'))
            }))
    {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::MODEL_COVERAGE,
            "Docker all-tags requires a repository without an explicit reference",
        );
        return;
    }
    let reference = if parsed.boolean("--all-tags") {
        ArtifactReference::Tag {
            value: ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::ArtifactField { glob: "*".into() },
            },
        }
    } else {
        reference
    };
    if image.as_literal().is_none() {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::MODEL_COVERAGE,
            "symbolic Docker image reference",
        );
    }
    let resource = artifact_resource(ArtifactEcosystem::Oci, endpoint, name, reference);
    if parsed.boolean("--all-tags") {
        builder.boundary(Boundary {
            reason: BoundaryReason::LIVE_INVENTORY,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Environment,
            domains: vec![Domain::new("artifact")],
            affected_resource: Some(resource.clone()),
            callee: None,
            provenance: vec![node],
            limit: None,
            detail: Some("Docker all-tags inventory is unavailable within this repository".into()),
        });
    }
    emit_artifact_mutation(
        builder,
        ctx,
        node,
        None,
        index,
        "artifact.publish",
        resource,
        Attrs::new(),
        None,
    );
}
