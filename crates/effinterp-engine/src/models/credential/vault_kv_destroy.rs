//! Vault KV destroy route recognition is shared between the Vault CLI and its HTTP API.

use super::CREDENTIAL_DELETE;
use super::credential_effects::{credential_flag_attr, emit_store_effects};
use super::credential_resource::credential_resource;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::Attrs;
use crate::word::Word;
use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr};

/// The secret a KV request to `path` permanently destroys, if the path is a
/// documented KV destroy route: a DELETE of `<mount>/metadata/<secret>` or a
/// write to `<mount>/destroy/<secret>`. The route is the earliest segment,
/// after the first, that names any KV v2 route, and the mount is every
/// segment before it; a later `metadata` or `destroy` is part of a secret's
/// name under that route (`secret/data/app/metadata/x`). The mount's KV
/// version is not visible here. A v2 metadata delete removes every version
/// and a v2 destroy removes the named versions. A v1 mount at that or any
/// shorter prefix deletes the secret stored at the rest of the path, which v1
/// keeps no copy of, so the delete is permanent either way. A v1 mount would
/// store the write as a secret instead; Nah cannot rule that out, so a write
/// keeps its ordinary effects beside the documented destroy. `sys`, `auth` and
/// `identity` are Vault's own mounts, never KV.
pub(crate) fn vault_kv_destroy_target(path: &str, delete: bool) -> Option<ResourceExpr> {
    const KV_ROUTES: &[&str] = &[
        "data", "metadata", "delete", "undelete", "destroy", "subkeys", "config",
    ];
    let path = path.strip_prefix('/').unwrap_or(path);
    let segments = path.split('/').collect::<Vec<_>>();
    let expected = if delete { "metadata" } else { "destroy" };
    let route = (1..segments.len()).find(|index| KV_ROUTES.contains(&segments[*index]))?;
    if segments[route] != expected {
        return None;
    }
    let (mount, secret) = (&segments[..route], &segments[route + 1..]);
    (!matches!(mount[0], "sys" | "auth" | "identity")
        && !secret.is_empty()
        && mount
            .iter()
            .chain(secret)
            .all(|segment| !matches!(*segment, "" | "." | "..")))
    .then(|| {
        credential_resource(
            "vault",
            Some(&Word::literal(mount.join("/"))),
            Some(&Word::literal(secret.join("/"))),
        )
    })
}

/// The attributes `vault kv metadata delete` and `vault kv destroy` give the
/// same destruction.
pub(super) fn vault_kv_destroy_attrs(delete: bool) -> Attrs {
    let mut attrs = Attrs::new();
    credential_flag_attr(&mut attrs, "destroy");
    if delete {
        attrs.insert("mode".into(), AttrValue::String("metadata".into()));
    }
    attrs
}

/// A Vault HTTP API request that destroys the KV secret `target`, sent by a
/// generic HTTP client whose own model emits the network request.
pub(crate) fn vault_http_destroy(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    target: ResourceExpr,
    delete: bool,
) {
    emit_store_effects(
        builder,
        ctx,
        node,
        CREDENTIAL_DELETE,
        vec![target],
        vault_kv_destroy_attrs(delete),
        true,
        false,
    );
}
