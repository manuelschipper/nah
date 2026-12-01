use effinterp_proto::{
    AttrValue, Effect, ExecutionNodeRef, ExecutionRealm, Modality, Operation, ProvenanceRef,
    ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::value::unresolved_resource;

/// A package spec fetched from outside the registry: a tarball or Git URL, a
/// hosted-Git shorthand (`github:`, `gitlab:`, `bitbucket:`, `gist:`), or the
/// bare `owner/repo` npm reads as a GitHub repository. Registry names, `npm:`
/// aliases, and `file:` or path specs are not.
pub(crate) fn remote_package_spec(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    if [
        "http://",
        "https://",
        "git://",
        "git+http://",
        "git+https://",
        "git+ssh://",
        "ssh://",
        "github:",
        "gitlab:",
        "bitbucket:",
        "gist:",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    !spec.starts_with(['@', '.', '/', '~'])
        && !spec.contains(':')
        && spec.split_once('/').is_some_and(|(owner, repo)| {
            !owner.is_empty() && !repo.is_empty() && !repo.contains('/')
        })
}

/// A package launcher installs a remotely fetched package and runs code from
/// it: the binary it selects, or the lifecycle scripts the install runs. A
/// tarball or Git-over-HTTP URL names the endpoint fetched; hosted-Git
/// shorthands and SSH remotes resolve through Git and npm configuration.
pub(crate) fn remote_package_execution(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    spec: &str,
) {
    let effect = |operation: &str, resource, attributes| Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes,
        modality: Modality::May,
        realm: ExecutionRealm::Host,
        condition: None,
        execution: ExecutionNodeRef(0),
        provenance: vec![model_node],
    };
    let url = spec.strip_prefix("git+").unwrap_or(spec);
    let endpoint = ["http://", "https://"]
        .iter()
        .any(|scheme| url.to_ascii_lowercase().starts_with(scheme))
        .then(|| crate::value::parse_url_endpoint(url))
        .flatten();
    let download = builder.effect(effect(
        "network.download",
        endpoint.map_or(unresolved_resource("network"), |identity| {
            ResourceExpr::Concrete { identity }
        }),
        Default::default(),
    ));
    let execution = builder.effect(effect(
        "process.code_execution",
        unresolved_resource("process"),
        [("source".to_string(), AttrValue::String("file".to_string()))]
            .into_iter()
            .collect(),
    ));
    if let (Some(download), Some(execution)) = (download, execution) {
        builder.flow_stage(crate::flow::FlowStage {
            execution: Some(builder.current_execution()),
            effects: vec![download, execution],
            bindings: vec![crate::flow::PortBinding {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from: crate::flow::BindEnd::Effect(download),
                to: crate::flow::BindEnd::Effect(execution),
            }],
            provenance: vec![model_node],
        });
    }
}
