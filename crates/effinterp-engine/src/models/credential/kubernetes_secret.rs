//! Kubernetes Secret reads add credential effects to the cluster request modeled by kubectl.

use super::CREDENTIAL_READ;
use super::credential_effects::{emit_store_effects, mark_explicit_credential_value_read};
use super::credential_resource::{credential_resource, named_credential_resource};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::Attrs;
use crate::word::Word;
use effinterp_proto::ProvenanceRef;

/// The data of the Kubernetes Secrets a `kubectl get` prints: each one named,
/// or with no name every Secret the request selects. `exact` is the caller's
/// certification that the whole request was read and its output format
/// carries the data.
pub(in crate::models) fn kubernetes_secret_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    namespace: Option<&Word>,
    names: &[Word],
    exact: bool,
) {
    let targets = if names.is_empty() {
        vec![credential_resource("kubernetes", namespace, None)]
    } else {
        names
            .iter()
            .map(|name| named_credential_resource("kubernetes", namespace, Some(name)))
            .collect()
    };
    let mut attrs = Attrs::new();
    if exact {
        mark_explicit_credential_value_read(&mut attrs);
    }
    // The cluster request is the Kubernetes model's own effect.
    emit_store_effects(
        builder,
        ctx,
        node,
        CREDENTIAL_READ,
        targets,
        attrs,
        exact,
        false,
    );
}
