use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};

use super::PlanBuilder;
use crate::value::fs_path_resource;

/// A move that put an entry at a path ([`PlanBuilder::moved_link_landing`]).
struct MoveLanding {
    /// The slot of the move's landing write.
    index: usize,
    /// Where the move took the entry from.
    source: ResourceExpr,
    /// The slot of the `filesystem.move` of that source.
    moved: usize,
    /// Whether the plan knows the move put the entry at the path, rather
    /// than inside it or somewhere it cannot tell.
    certain: bool,
}

/// The link creation a moved link started from
/// ([`PlanBuilder::moved_link_origin`]).
struct MovedLinkOrigin {
    /// The slot of the creation.
    creation: usize,
    /// Where it made the link.
    path: String,
    /// What the link named there, where the plan can say.
    target: Option<ResourceExpr>,
    provenance: Vec<ProvenanceRef>,
    /// Whether every move on the way is known to have put the link where
    /// the next one took it.
    certain: bool,
}

/// What [`PlanBuilder::follow_created_parent_links`] found above a path.
pub(crate) enum CreatedParentLinks {
    /// The path now runs through the targets of the created links; their
    /// creation evidence.
    Followed(Vec<ProvenanceRef>),
    /// A created link above the path leads somewhere the plan cannot name;
    /// the creation evidence of the links up to and including it.
    TargetUnknown(Vec<ProvenanceRef>),
}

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
            .or_else(|| {
                self.created_alias_identity_as_named(
                    &self.entry_named_if_changed(resource, end)?,
                    end,
                )
            })
    }

    fn created_alias_identity_as_named(
        &self,
        resource: &ResourceExpr,
        end: usize,
    ) -> Option<(ResourceExpr, Vec<ProvenanceRef>)> {
        if let Some((Some(target), provenance)) = self.created_link_at(resource, end) {
            return Some((target, provenance));
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = resource
        else {
            return None;
        };
        if let Some((target, provenance)) = self.moved_created_link_at(path, end) {
            return Some((fs_path_resource(&target?), provenance));
        }
        let (Some(target), provenance) = self.created_link_above(path, path.len(), end)? else {
            return None;
        };
        Some((
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: target },
            },
            provenance,
        ))
    }

    /// The link the latest change among the first `end` effects at exactly
    /// `resource` made there, and the resource it names (`None` when the
    /// plan cannot name it). Where the name may hold something else when
    /// this use runs, the link names nothing the plan can state either:
    /// a step that races the use, as background work does, may not have
    /// made it yet, and a change the use can run without (one branch of an
    /// `if`, a loop that may not iterate) leaves whatever the plan or the
    /// host had there before. A link made without `--force` over an entry
    /// the host showed fails, as `ln` does (EEXIST), and no link replaces a
    /// directory, forced or not (one the host showed, or one `mkdir` made
    /// there just before), so what stood there stays and nothing is
    /// returned.
    fn created_link_at(
        &self,
        resource: &ResourceExpr,
        end: usize,
    ) -> Option<(Option<ResourceExpr>, Vec<ProvenanceRef>)> {
        if !self.effects[..end]
            .iter()
            .enumerate()
            .any(|(index, effect)| &effect.resource == resource && self.may_make_link(index))
        {
            return None;
        }
        let (latest, certain, changed_before) = self.latest_name_change(resource, end)?;
        let change = &self.effects[latest];
        let Some((target, provenance)) = crate::resource_transfer::created_alias_identity(
            &self.effects[..end],
            &self.execution_nodes,
            &self.transfer_bindings,
            latest,
            // A link made inside a link the invocation made earlier is
            // recorded where that earlier link leads.
            &|spelled, before| {
                self.entry_named(spelled).or_else(|| {
                    let mut followed = spelled.clone();
                    matches!(
                        self.follow_created_parent_links_before(&mut followed, before),
                        Some(CreatedParentLinks::Followed(_))
                    )
                    .then_some(followed)
                })
            },
        ) else {
            // A removal, rename or other creation the use can run without
            // may leave an earlier link standing.
            if certain {
                return None;
            }
            let (_, provenance) = self.created_link_at(resource, latest)?;
            return Some((None, provenance));
        };
        // What the host showed at the name, where no earlier change of the
        // plan stands between.
        let held = (!changed_before)
            .then(|| self.host_entry_kind(change))
            .flatten();
        let forced =
            change.attributes.get("force") == Some(&effinterp_proto::AttrValue::Bool(true));
        // `mkdir` may have made the directory the link would replace.
        let directory_before = match self.latest_name_change(resource, latest) {
            Some((earlier, _, _)) => {
                self.effects[earlier].operation.as_str() == "filesystem.create"
                    && self.effects[earlier].attributes.get("directory")
                        == Some(&effinterp_proto::AttrValue::Bool(true))
            }
            None => held == Some(effinterp_proto::PathKind::Directory),
        };
        if held.is_some() && !forced || directory_before {
            return None;
        }
        let racing = self
            .source_hazards_at_current_stage()
            .any(|hazard| hazard.changes_identity && &hazard.resource == resource);
        // Alternatives that each leave the same link agree on its target.
        let alternative = !certain
            && (changed_before
                && self
                    .created_link_at(resource, latest)
                    .and_then(|(earlier, _)| earlier)
                    != target
                || held.is_some());
        Some((target.filter(|_| !racing && !alternative), provenance))
    }

    /// Whether the effect at slot `index` is a creation that can make a
    /// link, as [`crate::resource_transfer::created_alias_identity`] reads
    /// one: a symbolic link, an `ln` run, or a creation bound to the file it
    /// links.
    fn may_make_link(&self, index: usize) -> bool {
        let effect = &self.effects[index];
        effect.operation.as_str() == "filesystem.create"
            && (effect.attributes.get("symlink") == Some(&effinterp_proto::AttrValue::Bool(true))
                || self
                    .execution_nodes
                    .get(effect.execution.0 as usize)
                    .is_some_and(|execution| {
                        matches!(&execution.subject, effinterp_proto::Subject::Exec { argv, .. }
                            if argv.first().and_then(|head| head.rsplit('/').next()) == Some("ln"))
                    })
                || self
                    .transfer_bindings
                    .iter()
                    .any(|binding| binding.destination as usize == index))
    }

    /// The slot of the latest create, delete or move among the first `end`
    /// effects at exactly `resource` that this use can meet, whether it has
    /// surely run when this use runs, and whether an earlier such change
    /// this use can meet exists. A change in the other arm of an `if`,
    /// `case` or `&&`/`||` list this use is in never runs with it.
    fn latest_name_change(
        &self,
        resource: &ResourceExpr,
        end: usize,
    ) -> Option<(usize, bool, bool)> {
        let changes = self.effects[..end]
            .iter()
            .enumerate()
            .filter(|(_, effect)| {
                &effect.resource == resource
                    && matches!(
                        effect.operation.as_str(),
                        "filesystem.create" | "filesystem.delete" | "filesystem.move"
                    )
            });
        let changes = changes.map(|(index, _)| index).collect::<Vec<_>>();
        // Composing the walk's condition is costly; most changes carry none.
        let current = changes
            .iter()
            .any(|index| self.effects[*index].condition.is_some())
            .then(|| self.current_condition())
            .flatten();
        let mut changes = changes.into_iter().filter(|index| {
            !self.excluded_from_current_use(&self.effects[*index], current.as_ref())
        });
        let latest = changes.next_back()?;
        let changed_before = changes.next_back().is_some();
        Some((
            latest,
            self.runs_before_current_use(latest, current.as_ref()),
            changed_before,
        ))
    }

    /// Whether `change` and the effect being recorded now, under `current`,
    /// lie in different arms of one branch or short-circuit construct of the
    /// same run of the same script. A construct inside a loop can take both
    /// arms in one call, so a loop on either side excludes nothing.
    fn excluded_from_current_use(
        &self,
        change: &effinterp_proto::Effect,
        current: Option<&effinterp_proto::Condition>,
    ) -> bool {
        use effinterp_proto::ConditionKind;
        let (Some(condition), Some(current)) = (&change.condition, current) else {
            return false;
        };
        let repeats = |condition: &effinterp_proto::Condition| {
            condition
                .atoms()
                .iter()
                .any(|atom| atom.origin.kind == ConditionKind::Loop)
        };
        change.execution == self.current_execution()
            && !repeats(condition)
            && !repeats(current)
            && condition.excludes(current, &|atom| {
                matches!(
                    atom.origin.kind,
                    ConditionKind::Branch | ConditionKind::ShortCircuit
                )
            })
    }

    /// Where a use of the host path `path` leads when this invocation has
    /// surely made it a link before the use, to a target the plan names;
    /// `None` where it may not have (see [`Self::created_link_at`]).
    pub(crate) fn surely_created_link_target(&self, path: &str) -> Option<String> {
        let resource = ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath {
                path: path.to_string(),
            },
        };
        let end = self.effects.len();
        [
            Some(resource.clone()),
            self.entry_named_if_changed(&resource, end),
        ]
        .into_iter()
        .flatten()
        .find_map(|resource| {
            let (_, certain, _) = self.latest_name_change(&resource, end)?;
            match self.created_link_at(&resource, end)? {
                (
                    Some(ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    }),
                    _,
                ) if certain => Some(path),
                _ => None,
            }
        })
    }

    /// [`Self::entry_named`] of `resource`, asked only where one of the
    /// first `end` effects may make a link at a name with the same last
    /// component: naming the entry asks the host about every ancestor, and
    /// no link can have been made at that entry otherwise.
    fn entry_named_if_changed(&self, resource: &ResourceExpr, end: usize) -> Option<ResourceExpr> {
        fn last(resource: &ResourceExpr) -> Option<&str> {
            match resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => path.rsplit('/').next(),
                _ => None,
            }
        }
        let name = last(resource)?;
        self.effects[..end]
            .iter()
            .enumerate()
            .any(|(index, effect)| {
                self.may_make_link(index)
                    && last(&effect.resource).is_some_and(|made| made.eq_ignore_ascii_case(name))
            })
            .then(|| self.entry_named(resource))?
    }

    /// Whether the change at effect slot `index` has run whenever the
    /// effect being recorded now runs. Each condition the change carries
    /// must be one the current walk is under too, or, for the success of a
    /// short-circuit list's left side (`a && ln ...`), the current walk must
    /// be under the success of a longer left side of the same list that no
    /// `||` in it lets succeed without the change: no command recorded since
    /// the change runs on a failure of a left side reaching past it.
    /// `current` is the condition the walk is under.
    fn runs_before_current_use(
        &self,
        index: usize,
        current: Option<&effinterp_proto::Condition>,
    ) -> bool {
        use effinterp_proto::{Condition, ConditionAtom, ConditionKind};
        fn conjuncts(condition: &Condition) -> Vec<Condition> {
            match condition {
                Condition::All { conditions } => conditions.iter().flat_map(conjuncts).collect(),
                condition => vec![condition.identity()],
            }
        }
        let short_circuit = |condition: &Condition, polarity: bool| match condition {
            Condition::Atom { atom }
                if atom.origin.kind == ConditionKind::ShortCircuit
                    && atom.polarity == Some(polarity) =>
            {
                Some(atom.clone())
            }
            _ => None,
        };
        let same_list = |left: &ConditionAtom, right: &ConditionAtom| {
            left.origin.source_digest == right.origin.source_digest
                && left.origin.call_instance == right.origin.call_instance
                && left.origin.span.start == right.origin.span.start
        };
        let Some(condition) = &self.effects[index].condition else {
            return true;
        };
        let Some(current) = current else {
            return false;
        };
        let current = conjuncts(current);
        let skipped_by_or = |prefix: &ConditionAtom, list: &ConditionAtom| {
            self.effects[index + 1..].iter().any(|effect| {
                effect.condition.iter().flat_map(conjuncts).any(|conjunct| {
                    short_circuit(&conjunct, false).is_some_and(|failed| {
                        same_list(&failed, list)
                            && failed.origin.span.end > prefix.origin.span.end
                            && failed.origin.span.end <= list.origin.span.end
                    })
                })
            })
        };
        conjuncts(condition).iter().all(|conjunct| {
            if matches!(conjunct, Condition::Widened) {
                return false;
            }
            if current.contains(conjunct) {
                return true;
            }
            let Some(prefix) = short_circuit(conjunct, true) else {
                return false;
            };
            current.iter().any(|held| {
                short_circuit(held, true).is_some_and(|list| {
                    same_list(&prefix, &list)
                        && list.origin.span.end >= prefix.origin.span.end
                        && !skipped_by_or(&prefix, &list)
                })
            })
        })
    }

    /// The kind of entry the host showed, before the call, at the name the
    /// filesystem change `change` made; `None` where it showed nothing or
    /// cannot be asked. A link is reported as a link, not as what it leads
    /// to. The name is asked as the change spelled it, which the model that
    /// made it has usually asked already.
    fn host_entry_kind(
        &self,
        change: &effinterp_proto::Effect,
    ) -> Option<effinterp_proto::PathKind> {
        let path = match (change.attributes.get("spelled_path"), &change.resource) {
            (Some(effinterp_proto::AttrValue::String(spelled)), _) => spelled,
            (
                _,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                },
            ) => path,
            _ => return None,
        };
        if !path.starts_with('/') || !self.is_host_realm() || self.budget.observations.is_none() {
            return None;
        }
        match self.budget.observe_initial_path(path) {
            effinterp_proto::ObservationOutcome::Path(fact)
                if fact.kind != effinterp_proto::PathKind::Missing =>
            {
                Some(fact.kind)
            }
            _ => None,
        }
    }

    /// The nearest directory of `path`, among those ending no later than the
    /// separator at `deepest`, that this invocation created as a link, and
    /// `path` rejoined beneath the link's target (`None` when the plan cannot
    /// name that target).
    fn created_link_above(
        &self,
        path: &str,
        deepest: usize,
        end: usize,
    ) -> Option<(Option<String>, Vec<ProvenanceRef>)> {
        // The names this plan may have made links at, gathered once: every
        // directory of `path` is asked about, and most are none of them.
        let made = self.effects[..end]
            .iter()
            .enumerate()
            .filter(|(index, _)| self.may_make_link(*index))
            .filter_map(|(_, effect)| match &effect.resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => Some(path.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if made.is_empty() {
            return None;
        }
        for split in path.match_indices('/').map(|(index, _)| index).rev() {
            if split == 0 || split > deepest {
                continue;
            }
            let spelled = &path[..split];
            if let Some((target, provenance)) = self.moved_created_link_at(spelled, end) {
                let target = target.map(|target| format!("{target}/{}", &path[split + 1..]));
                return Some((target, provenance));
            }
            let name = spelled.rsplit('/').next();
            let exact = made.contains(&spelled);
            // A case-folding volume names an entry in any case.
            if !exact
                && !made.iter().any(|made| {
                    made.rsplit('/')
                        .next()
                        .zip(name)
                        .is_some_and(|(made, name)| made.eq_ignore_ascii_case(name))
                })
            {
                continue;
            }
            let parent = ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath {
                    path: spelled.to_string(),
                },
            };
            // A link is recorded by its entry, which a spelling through a
            // host link (`/tmp` for `/private/tmp`) reaches only by name.
            let found = if exact {
                self.created_link_at(&parent, end)
            } else {
                self.entry_named(&parent)
                    .and_then(|entry| self.created_link_at(&entry, end))
            };
            let Some((target, provenance)) = found else {
                continue;
            };
            let target = match target {
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: target },
                }) => Some(format!(
                    "{}/{}",
                    target.trim_end_matches('/'),
                    &path[split + 1..]
                )),
                _ => None,
            };
            return Some((target, provenance));
        }
        None
    }

    /// The target of a link this invocation made and then moved to `path`,
    /// and the evidence of its creation and moves; `None` where no move put
    /// a link the call made at `path`. `mv` renames the link onto its
    /// destination, or places it inside the destination, under its own
    /// name, when that is a directory ([`Self::move_renames_onto`]). The
    /// target is `None`, a gap, where the plan cannot say where the moved
    /// link leads: a move may not have run when the use runs, its
    /// destination may be a directory or not, or the link stores a text Nah
    /// does not know (`ln -sr`, a link no literal `ln` made, moved to
    /// another folder).
    fn moved_created_link_at(
        &self,
        path: &str,
        end: usize,
    ) -> Option<(Option<String>, Vec<ProvenanceRef>)> {
        let landing = self.moved_link_landing(path, end)?;
        let mut origin = self.moved_link_origin(&landing.source, landing.moved)?;
        origin
            .provenance
            .extend(self.effects[landing.index].provenance.iter().copied());
        let current = self.current_condition();
        if !landing.certain
            || !origin.certain
            || !self.runs_before_current_use(landing.index, current.as_ref())
        {
            return Some((None, origin.provenance));
        }
        let creation = &self.effects[origin.creation];
        let moved_to = fs_path_resource(path);
        let folder = |path: &str| path.rsplit_once('/').map(|(folder, _)| folder.to_string());
        let target = self
            .execution_nodes
            .get(creation.execution.0 as usize)
            .and_then(|execution| {
                crate::resource_transfer::ln_target_after_move(
                    creation,
                    execution,
                    &|spelled| self.entry_named(spelled),
                    &moved_to,
                )
            })
            // A link no literal `ln` made leads where it led while it stays
            // in its folder.
            .or_else(|| {
                origin
                    .target
                    .filter(|_| folder(&origin.path) == folder(path))
            })
            .and_then(|target| match target {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => Some(path.trim_end_matches('/').to_string()),
                _ => None,
            });
        Some((target, origin.provenance))
    }

    /// The move among the first `end` effects that last put an entry at
    /// `path`: one that renamed its source onto `path`, or one that placed
    /// its source, named as `path` is, inside the directory above `path`.
    fn moved_link_landing(&self, path: &str, end: usize) -> Option<MoveLanding> {
        let latest_change = |path: &str, end: usize| {
            let resource = fs_path_resource(path);
            self.effects[..end].iter().rposition(|effect| {
                effect.resource == resource
                    && crate::resource_transfer::changes_stored_identity(effect)
            })
        };
        let at_path = latest_change(path, end);
        if let Some(index) = at_path
            && let Some((source, moved)) = self.move_source(index)
        {
            match self.move_renames_onto(path, index) {
                Some(true) => {
                    return Some(MoveLanding {
                        index,
                        source,
                        moved,
                        certain: true,
                    });
                }
                None => {
                    return Some(MoveLanding {
                        index,
                        source,
                        moved,
                        certain: false,
                    });
                }
                // The move placed its source inside `path`.
                Some(false) => {}
            }
        }
        let (folder, name) = path.rsplit_once('/')?;
        let index = latest_change(folder, end)?;
        if at_path.is_some_and(|changed| changed > index) {
            return None;
        }
        let (source, moved) = self.move_source(index)?;
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: source_path },
        } = &source
        else {
            return None;
        };
        if source_path.trim_end_matches('/').rsplit('/').next() != Some(name) {
            return None;
        }
        let placed = self.writes_into_directory(index as u32);
        let certain = match self.move_renames_onto(folder, index) {
            _ if placed => true,
            Some(true) => return None,
            Some(false) => true,
            None => false,
        };
        Some(MoveLanding {
            index,
            source,
            moved,
            certain,
        })
    }

    /// The source a move's landing write at slot `index` took its entry
    /// from, and the slot of that move.
    fn move_source(&self, index: usize) -> Option<(ResourceExpr, usize)> {
        let landing = &self.effects[index];
        if landing.operation.as_str() != "filesystem.write" {
            return None;
        }
        let [binding] = self
            .transfer_bindings
            .iter()
            .filter(|binding| binding.destination as usize == index)
            .collect::<Vec<_>>()[..]
        else {
            return None;
        };
        let source = self.effects.get(binding.source as usize)?;
        if source.operation.as_str() != "filesystem.delete" || source.execution != landing.execution
        {
            return None;
        }
        let moved = self.effects[..binding.source as usize]
            .iter()
            .rposition(|effect| {
                effect.operation.as_str() == "filesystem.move"
                    && effect.resource == source.resource
                    && effect.execution == source.execution
            })?;
        Some((source.resource.clone(), moved))
    }

    /// Whether the move whose landing write is at slot `index` renamed its
    /// source onto `destination` (`Some(true)`) or placed it inside it, a
    /// directory (`Some(false)`); `None` where the plan cannot tell. The mv
    /// model records a placement into a directory the host showed or a
    /// trailing slash names. A directory an earlier step made, or anything
    /// made beneath the name, makes it a directory too; any other earlier
    /// change there leaves it unknown. Otherwise the host's answer decides:
    /// a missing name or a file is renamed onto, a directory, or a link to
    /// one, takes the entry inside.
    fn move_renames_onto(&self, destination: &str, index: usize) -> Option<bool> {
        if self.writes_into_directory(index as u32) {
            return Some(false);
        }
        let beneath = format!("{}/", destination.trim_end_matches('/'));
        let mut earlier = self.effects[..index].iter().filter(|effect| {
            crate::resource_transfer::changes_stored_identity(effect)
                && matches!(&effect.resource, ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } if path == destination || path.starts_with(&beneath))
        });
        if let Some(effect) = earlier.next() {
            let directory = |effect: &effinterp_proto::Effect| {
                effect.attributes.get("directory") == Some(&effinterp_proto::AttrValue::Bool(true))
                    || matches!(&effect.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } if path.starts_with(&beneath))
            };
            return (directory(effect) || earlier.any(directory)).then_some(false);
        }
        if self.budget.may_be_copied(destination) || self.budget.may_be_extracted(destination) {
            return None;
        }
        let effinterp_proto::ObservationOutcome::Path(fact) =
            self.budget.observe_initial_path(destination)
        else {
            return None;
        };
        use effinterp_proto::{Fact, PathKind};
        match (fact.kind, &fact.followed) {
            (PathKind::Directory, _) => Some(false),
            (PathKind::Symlink, Fact::Known(target)) => match target.kind {
                Fact::Known(PathKind::Directory) => Some(false),
                Fact::Known(_) => Some(true),
                Fact::Unavailable(_) => None,
            },
            (PathKind::Symlink, Fact::Unavailable(_)) => None,
            _ => Some(true),
        }
    }

    /// The link creation a link the call moved to `source` started from,
    /// followed back through earlier moves, as it stood before slot
    /// `before`.
    fn moved_link_origin(&self, source: &ResourceExpr, before: usize) -> Option<MovedLinkOrigin> {
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = source
        else {
            return None;
        };
        if let Some((target, provenance)) = self.created_link_at(source, before) {
            let (creation, _, _) = self.latest_name_change(source, before)?;
            return Some(MovedLinkOrigin {
                creation,
                path: path.clone(),
                target,
                provenance,
                certain: true,
            });
        }
        let landing = self.moved_link_landing(path, before)?;
        let mut origin = self.moved_link_origin(&landing.source, landing.moved)?;
        origin
            .provenance
            .extend(self.effects[landing.index].provenance.iter().copied());
        origin.certain &= landing.certain;
        Some(origin)
    }

    /// Rewrite a host path, or the literal directory of a glob, that lies
    /// beneath a link this invocation created to the same path through the
    /// link's target. Pathname resolution follows a link in every ancestor
    /// position, whatever the operation, and the host's initial snapshot
    /// predates the link, so the plan's own creation evidence is the only
    /// way to the entry the operation meets. The final component of a path
    /// is left as it is: a delete, move or metadata operation names the link
    /// itself, and a read or write follows it on its own
    /// ([`Self::follow_created_content_identity`]).
    ///
    /// `None` when no created link lies above the path. A created link whose
    /// target the plan cannot name leaves the resource as spelled and
    /// returns [`CreatedParentLinks::TargetUnknown`], for the caller to
    /// state the gap.
    pub(crate) fn follow_created_parent_links(
        &self,
        resource: &mut ResourceExpr,
    ) -> Option<CreatedParentLinks> {
        self.follow_created_parent_links_before(resource, self.effects.len())
    }

    fn follow_created_parent_links_before(
        &self,
        resource: &mut ResourceExpr,
        end: usize,
    ) -> Option<CreatedParentLinks> {
        let mut nodes = Vec::new();
        let mut seen = vec![resource.clone()];
        loop {
            let (path, deepest) = match &mut *resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => {
                    let deepest = path.trim_end_matches('/').rfind('/');
                    (path, deepest)
                }
                // The matches of a glob lie beneath the directory its
                // literal text spells, so a link there is followed too.
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
                } => {
                    let deepest = glob
                        .find(['*', '?', '[', '{', '\\'])
                        .and_then(|pattern| glob[..pattern].rfind('/'));
                    (glob, deepest)
                }
                _ => break,
            };
            if !path.starts_with('/') {
                break;
            }
            let Some(deepest) = deepest else {
                break;
            };
            let Some((target, provenance)) = self.created_link_above(path, deepest, end) else {
                break;
            };
            let Some(target) = target else {
                nodes.extend(provenance);
                return Some(CreatedParentLinks::TargetUnknown(nodes));
            };
            // A descriptor or `/proc/self` path resolves in the process that
            // opens it, so the descriptor model reads it by the spelling.
            if crate::models::common::is_per_process(&target) {
                break;
            }
            nodes.extend(provenance);
            *path = target;
            if seen.contains(resource) {
                break;
            }
            seen.push(resource.clone());
        }
        (!nodes.is_empty()).then_some(CreatedParentLinks::Followed(nodes))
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
