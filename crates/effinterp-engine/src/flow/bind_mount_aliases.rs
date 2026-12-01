use effinterp_proto::{CausalAssurance, Effect, Modality, OccurrenceId, ResourceExpr};

use super::causal_graph::CausalGraphBuilder;
use super::concrete_path;

/// A bind mount aliases concrete paths with the same suffix under both roots.
pub(super) fn add_bind_mount_aliases(
    graph: &mut CausalGraphBuilder<'_>,
    effects: &[Effect],
    effect_nodes: &[Option<OccurrenceId>],
) {
    use effinterp_proto::{CausalReason, ContainerStorage, ExecutionRealm, ResourceIdentity};
    for container in effects {
        let ResourceExpr::Concrete {
            identity:
                ResourceIdentity::Container {
                    runtime,
                    name,
                    image,
                    storage,
                },
        } = &container.resource
        else {
            continue;
        };
        let container_name = name.as_ref().or(image.as_ref());
        for mount in storage {
            let ContainerStorage::BindMount {
                host_path,
                container_path,
                ..
            } = mount
            else {
                continue;
            };
            let (Some(host_root), Some(container_root)) =
                (concrete_path(host_path), concrete_path(container_path))
            else {
                continue;
            };
            for (host_index, host_effect) in effects.iter().enumerate() {
                if host_effect.realm != ExecutionRealm::Host {
                    continue;
                }
                let Some(host_path) = concrete_path(&host_effect.resource) else {
                    continue;
                };
                let Some(suffix) = path_suffix(host_path, host_root) else {
                    continue;
                };
                for (guest_index, guest_effect) in effects.iter().enumerate() {
                    if !matches!(
                        &guest_effect.realm,
                        ExecutionRealm::Container { runtime: guest_runtime, name: guest_name }
                            if guest_runtime == runtime
                                && container_name.is_some_and(|name| name == guest_name)
                    ) {
                        continue;
                    }
                    let Some(guest_path) = concrete_path(&guest_effect.resource) else {
                        continue;
                    };
                    if path_suffix(guest_path, container_root) != Some(suffix) {
                        continue;
                    }
                    let host = effect_nodes.get(host_index).and_then(Option::as_ref);
                    let guest = effect_nodes.get(guest_index).and_then(Option::as_ref);
                    for (from, to) in [(host, guest), (guest, host)] {
                        graph.add_causal_edge(
                            from,
                            to,
                            CausalReason::Alias,
                            CausalAssurance::Conservative,
                            Modality::May,
                            None,
                            Vec::new(),
                        );
                    }
                }
            }
        }
    }
}

fn path_suffix<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if path == root {
        Some("")
    } else {
        path.strip_prefix(root)?.strip_prefix('/')
    }
}
