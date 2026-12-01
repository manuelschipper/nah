use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};

use super::PlanBuilder;

impl PlanBuilder {
    /// Rewrite `resource` to what the invocation's own link creations say it
    /// names, and return the creation evidence used. A link can name another
    /// link; the chain is finite because each step consumes one creation this
    /// plan already recorded and a name may not repeat, so `ln -s a b;
    /// ln -s b a` stops instead of walking forever.
    pub(crate) fn follow_created_aliases(&self, resource: &mut ResourceExpr) -> Vec<ProvenanceRef> {
        self.follow_created_aliases_before(resource, self.effects.len())
    }

    pub(super) fn follow_created_aliases_before(
        &self,
        resource: &mut ResourceExpr,
        end: usize,
    ) -> Vec<ProvenanceRef> {
        let mut nodes = Vec::new();
        let mut seen = vec![resource.clone()];
        while let Some((target, provenance)) = self.created_alias_identity_before(resource, end) {
            if seen.contains(&target) {
                break;
            }
            seen.push(target.clone());
            *resource = target;
            nodes.extend(provenance);
        }
        nodes
    }

    /// Resolve content through names established by this invocation. A move
    /// carries an already-observed identity, so reaching one also tells the
    /// caller not to query the host's now-obsolete path state.
    pub(crate) fn follow_created_content_identity(
        &self,
        resource: &mut ResourceExpr,
    ) -> (Vec<ProvenanceRef>, bool) {
        let mut nodes = Vec::new();
        let mut seen = vec![resource.clone()];
        loop {
            if let Some((target, provenance)) = self.moved_content_identity(resource) {
                if seen.contains(&target) {
                    return (nodes, true);
                }
                *resource = target;
                nodes.extend(provenance);
                return (nodes, false);
            }
            let Some((target, provenance)) = self.created_alias_identity(resource) else {
                return (nodes, true);
            };
            if seen.contains(&target) {
                return (nodes, true);
            }
            seen.push(target.clone());
            *resource = target;
            nodes.extend(provenance);
        }
    }

    fn moved_content_identity(
        &self,
        resource: &ResourceExpr,
    ) -> Option<(ResourceExpr, Vec<ProvenanceRef>)> {
        let resolve = |candidate: &ResourceExpr| {
            if self
                .source_hazards_at_current_stage()
                .any(|hazard| hazard.changes_identity && &hazard.resource == candidate)
            {
                return None;
            }
            let current_condition = self.current_condition();
            let (slot, target, evidence) = crate::resource_transfer::moved_content_identity(
                &self.effects,
                &self.execution_nodes,
                &self.transfer_bindings,
                &self.provenance,
                candidate,
                self.current_execution(),
                current_condition.as_ref(),
            )?;
            (!self.writes_into_directory(slot)).then_some((target, evidence))
        };
        resolve(resource).or_else(|| resolve(&self.entry_named(resource)?))
    }

    /// Whether this plan names host paths by their entries. A Windows plan
    /// keeps the spelling: the host answers a rooted POSIX spelling there
    /// with a drive path, another grammar than the one the command wrote.
    pub(super) fn names_by_entry(&self) -> bool {
        self.is_host_realm() && self.path_platform == effinterp_proto::PathPlatform::Posix
    }

    /// Rename the host path `resource` spells to the name its entry carries
    /// (`models::common::resolved_entry_name`), a glob by the directory its
    /// literal text spells. Returns the spelling it was renamed from, and
    /// whether that was one concrete path. A selection of several members,
    /// as `find` states a root and everything below it, keeps its spelling:
    /// its members are read together and must stay named alike.
    pub(super) fn name_by_entry(&mut self, resource: &mut ResourceExpr) -> Option<(String, bool)> {
        use crate::models::common::{resolved_entry_name, resolved_pattern_name};
        let (name, concrete) = match resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => (path, true),
            ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
            } => (glob, false),
            _ => return None,
        };
        let entry = if concrete {
            resolved_entry_name(&self.budget, name)
        } else {
            resolved_pattern_name(&self.budget, name)
        }
        .filter(|entry| entry != name)?;
        self.renamed_entries = true;
        Some((std::mem::replace(name, entry), concrete))
    }

    /// Record that an effect's resource was renamed from its spelling.
    pub(crate) fn note_renamed_entry(&mut self) {
        self.renamed_entries = true;
    }

    /// The name the plan's effects carry for the host path `path`, when it
    /// differs from the spelling: its entry, every parent directory resolved
    /// (`models::common::resolved_entry_name`). A lookup among recorded
    /// effects and writes by a path as a command spelled it asks this, so
    /// `/tmp/p.sh` finds the write named `/private/tmp/p.sh`.
    pub(super) fn entry_named_path(&self, path: &str) -> Option<String> {
        if !self.renamed_entries || !self.names_by_entry() {
            return None;
        }
        crate::models::common::resolved_entry_name(&self.budget, path).filter(|entry| entry != path)
    }

    /// [`Self::entry_named_path`] of a concrete filesystem resource.
    pub(super) fn entry_named(&self, resource: &ResourceExpr) -> Option<ResourceExpr> {
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = resource
        else {
            return None;
        };
        Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath {
                path: self.entry_named_path(path)?,
            },
        })
    }

    /// The host path a use of `path` actually reaches, when the invocation
    /// created that name as a link to somewhere else.
    pub(crate) fn created_alias_path(&self, path: &str) -> Option<(String, Vec<ProvenanceRef>)> {
        let mut resource = ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath {
                path: path.to_string(),
            },
        };
        let provenance = self.follow_created_aliases(&mut resource);
        if provenance.is_empty() {
            return None;
        }
        match resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Some((path, provenance)),
            _ => None,
        }
    }

    pub(crate) fn archived_symlink_source(
        &self,
        resource: &ResourceExpr,
    ) -> Option<(ResourceExpr, String, Vec<ProvenanceRef>)> {
        let resolve = |candidate: &ResourceExpr| {
            crate::resource_transfer::archived_symlink_source(
                &self.effects,
                &self.execution_nodes,
                candidate,
            )
        };
        resolve(resource).or_else(|| resolve(&self.entry_named(resource)?))
    }

    /// What a path created as a link earlier in this invocation names, from
    /// the plan's own evidence. The host's initial snapshot predates such a
    /// path, so it is the only evidence there is.
    ///
    /// Walk order is that evidence, so a creation the walk cannot place before
    /// this use — background work, or a region a later iteration re-enters —
    /// says nothing about the name this use meets.
    pub(crate) fn created_alias_identity(
        &self,
        resource: &ResourceExpr,
    ) -> Option<(ResourceExpr, Vec<ProvenanceRef>)> {
        self.created_alias_identity_before(resource, self.effects.len())
    }

    fn created_alias_identity_before(
        &self,
        resource: &ResourceExpr,
        end: usize,
    ) -> Option<(ResourceExpr, Vec<ProvenanceRef>)> {
        self.created_alias_identity_as_named(resource, end)
            .or_else(|| self.created_alias_identity_as_named(&self.entry_named(resource)?, end))
    }

    fn created_alias_identity_as_named(
        &self,
        resource: &ResourceExpr,
        end: usize,
    ) -> Option<(ResourceExpr, Vec<ProvenanceRef>)> {
        let resolve = |candidate: &ResourceExpr| {
            if self
                .source_hazards_at_current_stage()
                .any(|hazard| hazard.changes_identity && &hazard.resource == candidate)
            {
                return None;
            }
            crate::resource_transfer::created_alias_identity(
                &self.effects[..end],
                &self.execution_nodes,
                &self.transfer_bindings,
                candidate,
                &|spelled| self.entry_named(spelled),
            )
        };
        if let Some(identity) = resolve(resource) {
            return Some(identity);
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = resource
        else {
            return None;
        };
        for split in path.match_indices('/').map(|(index, _)| index).rev() {
            if split == 0 {
                continue;
            }
            let parent = ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath {
                    path: path[..split].to_string(),
                },
            };
            let Some((target, provenance)) = resolve(&parent) else {
                continue;
            };
            let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: target },
            } = target
            else {
                return None;
            };
            return Some((
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: format!("{}/{}", target.trim_end_matches('/'), &path[split + 1..]),
                    },
                },
                provenance,
            ));
        }
        None
    }

    /// Whether the effect at `index` is on `resource` as a command spelled
    /// it: the effect carries the name of the path's entry
    /// ([`Self::entry_named_path`]), which differs from the spelling beneath
    /// a linked directory.
    pub(crate) fn effect_is_on(&self, index: usize, resource: &ResourceExpr) -> bool {
        let Some(recorded) = self.effect_resource(index) else {
            return false;
        };
        recorded == resource || self.entry_named(resource).as_ref() == Some(recorded)
    }
}
