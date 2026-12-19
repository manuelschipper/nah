use std::collections::BTreeMap;

use effinterp_proto::{AttrValue, ContainerStorage, ProvenanceRef, ResourceExpr, ResourceIdentity};

use super::split_word_once;
use crate::builder::PlanBuilder;
use crate::paths::{mounted_path, resolve_fs_word};
use crate::resource_transfer::TransferBinding;
use crate::word::Word;

/// The caller's working directory resolves only the host side of a bind mount.
pub(super) fn parse_container_storage(
    spec: &Word,
    cwd: Option<&str>,
    mount: bool,
) -> Option<ContainerStorage> {
    if mount {
        let mut fields = BTreeMap::new();
        let mut remaining = spec.clone();
        let mut read_only = false;
        loop {
            let (field, next) = split_word_once(&remaining, ',')
                .map_or((remaining.clone(), None), |(field, next)| {
                    (field, Some(next))
                });
            read_only |= field.as_literal().is_some_and(mount_is_read_only);
            if let Some((key, value)) = field.split_assignment() {
                fields.insert(key.to_string(), value);
            }
            let Some(next) = next else { break };
            remaining = next;
        }
        let source = fields.get("source").or_else(|| fields.get("src"))?;
        let target = fields
            .get("target")
            .or_else(|| fields.get("dst"))
            .or_else(|| fields.get("destination"))?;
        if source.as_literal() == Some("") || target.as_literal() == Some("") {
            return None;
        }
        let container_path = resolve_fs_word(target, None);
        return match fields.get("type").and_then(Word::as_literal) {
            Some("bind") => Some(ContainerStorage::BindMount {
                host_path: resolve_fs_word(source, cwd),
                container_path,
                read_only,
            }),
            None | Some("volume") => Some(ContainerStorage::Volume {
                name: source.as_literal()?.to_string(),
                container_path,
            }),
            _ => None,
        };
    }
    let (source, target) = split_word_once(spec, ':')?;
    let (target, read_only) =
        split_word_once(&target, ':').map_or((target, false), |(target, options)| {
            let read_only = options.as_literal().is_some_and(mount_is_read_only);
            (target, read_only)
        });
    if source.parts.is_empty() || target.parts.is_empty() {
        return None;
    }
    let container_path = resolve_fs_word(&target, None);
    if let Some(source) = source.as_literal()
        && !source.starts_with('/')
        && !source.starts_with('.')
        && !source.starts_with('~')
    {
        return Some(ContainerStorage::Volume {
            name: source.to_string(),
            container_path,
        });
    }
    Some(ContainerStorage::BindMount {
        host_path: resolve_fs_word(&source, cwd),
        container_path,
        read_only,
    })
}

/// Bind mount projection keeps the container effects and appends their host
/// consequences, using both the inner command and mount arguments as evidence.
pub(crate) fn project_bind_mount_effects(
    builder: &mut PlanBuilder,
    start: usize,
    realm: &effinterp_proto::ExecutionRealm,
    storage: &[ContainerStorage],
    provenance: &[ProvenanceRef],
) {
    let mut projected = BTreeMap::<u32, Vec<u32>>::new();
    let mut project = |builder: &mut PlanBuilder, indices: std::ops::Range<usize>| {
        for index in indices {
            let effect = builder.effect_at(index).unwrap();
            if &effect.realm != realm || effect.operation.domain() != "filesystem" {
                continue;
            }
            let write = effect.operation.as_str() != "filesystem.read";
            let mut resources: Vec<_> = mounted_resource(&effect.resource, storage, write)
                .into_iter()
                .collect();
            resources.extend(ancestor_mount_resources(
                &effect.resource,
                storage,
                write,
                effect.attributes.get("recursive") == Some(&AttrValue::Bool(true)),
            ));
            let original = effect.clone();
            for resource in resources {
                let mut effect = original.clone();
                effect.resource = resource;
                effect.realm = builder.current_realm();
                effect
                    .attributes
                    .remove(crate::models::common::SPELLED_PATH);
                effect.provenance.extend_from_slice(provenance);
                if let Some(slot) = builder.effect_in_domain(effect, "filesystem") {
                    builder.note_bind_mount_effect_projection(index, slot as usize);
                    projected.entry(index as u32).or_default().push(slot);
                }
            }
        }
    };
    let end = builder.effects_len();
    let mut index = start;
    while index < end {
        let effect = builder.effect_at(index).unwrap();
        if &effect.realm == realm
            && effect.operation.domain() == "filesystem"
            && effect.condition.is_some()
            && builder.effect_execution_command(index) == Some("mv")
        {
            let execution = effect.execution;
            let command_end = (index + 1..end)
                .find(|&next| builder.effect_execution(next) != Some(execution))
                .unwrap_or(end);
            if let Some(second) = (index + 1..command_end)
                .find(|&next| builder.effect_at(next).unwrap().condition != effect.condition)
            {
                // Both parser readings start before the move. Their host
                // projections must see the same pre-move filesystem too.
                let budget = builder.budget();
                let before_move = budget.region_entry_filesystem();
                project(builder, index..second);
                budget.walk_from_region_entry(&before_move, || {
                    project(builder, second..command_end);
                });
            } else {
                project(builder, index..command_end);
            }
            index = command_end;
        } else {
            project(builder, index..index + 1);
            index += 1;
        }
    }
    // Reuse only the model's recorded pairings. An unmounted endpoint keeps
    // its container identity when content crosses a bind-mount boundary.
    for binding in builder.recorded_transfers().to_vec() {
        if !projected.contains_key(&binding.source) && !projected.contains_key(&binding.destination)
        {
            continue;
        }
        let sources = projected
            .get(&binding.source)
            .map_or(std::slice::from_ref(&binding.source), Vec::as_slice);
        let destinations = projected
            .get(&binding.destination)
            .map_or(std::slice::from_ref(&binding.destination), Vec::as_slice);
        for &source in sources {
            for &destination in destinations {
                builder.transfer_binding(TransferBinding {
                    source,
                    destination,
                    ..binding
                });
            }
        }
    }
}

fn ancestor_mount_resources(
    resource: &ResourceExpr,
    storage: &[ContainerStorage],
    write: bool,
    recursive: bool,
) -> Vec<ResourceExpr> {
    if let ResourceExpr::Union { alternatives } = resource {
        return alternatives
            .iter()
            .flat_map(|resource| ancestor_mount_resources(resource, storage, write, recursive))
            .collect();
    }
    let mut resources = Vec::new();
    for mount in storage {
        let container_path = match mount {
            ContainerStorage::BindMount { container_path, .. }
            | ContainerStorage::Volume { container_path, .. } => container_path,
        };
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: target },
        } = container_path
        else {
            continue;
        };
        let Some((host, _)) = mounted_path(target, storage, write) else {
            continue;
        };
        let mut ancestor = target.as_str();
        loop {
            let reached = match resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => recursive && ancestor != target && path == ancestor,
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
                } => recursive && effinterp_proto::glob_match(glob, ancestor) == Ok(true),
                _ => false,
            };
            if reached {
                resources.push(host.clone());
                break;
            }
            if let ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob, narrowing },
            } = resource
                && let Some(root) = glob.strip_suffix("/**")
                && ancestor != target
                && effinterp_proto::glob_match(if root.is_empty() { "/" } else { root }, ancestor)
                    == Ok(true)
            {
                resources.push(mounted_glob(host, "**", narrowing));
                break;
            }
            if ancestor == "/" {
                break;
            }
            let Some((parent, _)) = ancestor.rsplit_once('/') else {
                break;
            };
            ancestor = if parent.is_empty() { "/" } else { parent };
        }
    }
    resources.sort_by_key(effinterp_proto::canonical_json);
    resources.dedup();
    resources
}

fn mounted_resource(
    resource: &ResourceExpr,
    storage: &[ContainerStorage],
    write: bool,
) -> Option<ResourceExpr> {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => {
            let (host, suffix) = mounted_path(path, storage, write)?;
            Some(crate::paths::resolve_fs_path_with_cwd(
                suffix,
                Some(host.clone()),
            ))
        }
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, narrowing },
        } => {
            let (host, suffix) = mounted_path(glob, storage, write)?;
            Some(mounted_glob(host, suffix, narrowing))
        }
        ResourceExpr::Union { alternatives } => {
            let alternatives: Vec<_> = alternatives
                .iter()
                .filter_map(|resource| mounted_resource(resource, storage, write))
                .collect();
            (!alternatives.is_empty()).then_some(ResourceExpr::Union { alternatives })
        }
        ResourceExpr::Property { base, name } => Some(ResourceExpr::Property {
            base: Box::new(mounted_resource(base, storage, write)?),
            name: name.clone(),
        }),
        _ => None,
    }
}

fn mounted_glob(
    host: &ResourceExpr,
    suffix: &str,
    narrowing: &effinterp_proto::FsNarrowing,
) -> ResourceExpr {
    if let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = host
    {
        return ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath {
                glob: format!(
                    "{}/{suffix}",
                    crate::paths::escape_fs_glob_path(path.trim_end_matches('/'))
                ),
                narrowing: narrowing.clone(),
            },
        };
    }
    ResourceExpr::Join {
        parts: vec![
            host.clone(),
            ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath {
                    glob: suffix.to_string(),
                    narrowing: narrowing.clone(),
                },
            },
        ],
    }
}

fn mount_is_read_only(option: &str) -> bool {
    option.split(',').any(|option| {
        let (name, value) = option.split_once('=').unwrap_or((option, "true"));
        matches!(name, "ro" | "readonly") && value == "true"
    })
}
