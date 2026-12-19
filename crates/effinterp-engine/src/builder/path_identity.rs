use effinterp_proto::{ExecutionRealm, ProvenanceRef, ResourceExpr, ResourceIdentity};

use super::PlanBuilder;
use crate::value::fs_path_resource;

/// How many links one path lookup follows before the kernel fails it with
/// ELOOP: macOS's `MAXSYMLINKS` (32), the smaller of the two hosts' limits
/// (Linux allows 40). A link whose target runs through itself
/// (`ln -s a/x a`) names a longer path at every step and never repeats, so
/// every walk over the links a call made stops here. Past it the lookup
/// names nothing the plan can state: the walk gives no target, never the
/// path it had reached.
const CREATED_LINK_HOP_LIMIT: usize = 32;

/// How many paths a path beneath links the call made may reach across the
/// alternatives of the call ([`PlanBuilder::follow_created_parent_links`])
/// before the plan stops naming them: past it, the links lead somewhere
/// the plan cannot name. Each branch that leaves a different link doubles
/// the paths a chain of such links can reach.
const CREATED_LINK_ALTERNATIVE_LIMIT: usize = 16;

/// What a walk through the invocation's created links found.
pub(crate) enum CreatedLinkReach {
    /// The path now runs through the targets of the created links; their
    /// creation evidence.
    Followed {
        provenance: Vec<ProvenanceRef>,
        incomplete: bool,
    },
    /// A created link above the path leads somewhere the plan cannot name;
    /// the creation evidence of the links up to and including it.
    TargetUnknown(Vec<ProvenanceRef>),
    /// More distinct targets remain than the plan can enumerate.
    Unbounded(Vec<ProvenanceRef>),
}

/// A source lookup with multiple possible targets through created links.
pub(crate) enum CreatedSourceAlternatives {
    Bounded {
        paths: Vec<String>,
        incomplete: bool,
        provenance: Vec<ProvenanceRef>,
    },
    Unbounded(Vec<ProvenanceRef>),
}

impl PlanBuilder {
    /// Remember which container effect a projected host effect carries. A
    /// later host lookup keys name history by the projected path, but a link
    /// creation still needs the container command to recover its stored text.
    pub(crate) fn note_bind_mount_effect_projection(&mut self, source: usize, projected: usize) {
        self.bind_mount_effect_sources.push((projected, source));
    }

    fn bind_mount_effect_source(&self, projected: usize) -> Option<usize> {
        self.bind_mount_effect_sources
            .iter()
            .rev()
            .find_map(|(candidate, source)| (*candidate == projected).then_some(*source))
    }

    /// The command that created the link at `index`. A projected symbolic
    /// link is a host effect, but its stored text still comes from the guest
    /// command that produced it. A projected hard link keeps the host
    /// execution so its exact projected source-to-create binding names the
    /// inode instead of the guest operand spelling.
    fn link_creation_execution(&self, index: usize) -> Option<&effinterp_proto::ExecutionNode> {
        let projected_symbolic = self.effects.get(index)?.attributes.get("symlink")
            == Some(&effinterp_proto::AttrValue::Bool(true));
        let source = if projected_symbolic {
            self.bind_mount_effect_source(index).unwrap_or(index)
        } else {
            index
        };
        let execution = self.effects.get(source)?.execution;
        self.execution_nodes.get(execution.0 as usize)
    }

    /// The creation as its command recorded it, before a bind mount gives
    /// the entry a host name.
    fn link_creator_effect(&self, index: usize) -> Option<&effinterp_proto::Effect> {
        let projected_symbolic = self.effects.get(index)?.attributes.get("symlink")
            == Some(&effinterp_proto::AttrValue::Bool(true));
        let source = if projected_symbolic {
            self.bind_mount_effect_source(index).unwrap_or(index)
        } else {
            index
        };
        self.effects.get(source)
    }

    /// Name an argv destination in the realm where the link command ran.
    fn creator_link_entry_named(
        &self,
        index: usize,
        spelled: &ResourceExpr,
        before: usize,
    ) -> Option<ResourceExpr> {
        let creator = self.link_creator_effect(index)?;
        self.link_entry_named_in_realm(spelled, before, &creator.realm)
    }

    /// Source dispatch needs each known target even when a single-source
    /// resolver cannot certify the selection.
    pub(crate) fn created_source_alternatives(
        &self,
        path: &str,
    ) -> Option<CreatedSourceAlternatives> {
        if !self.is_host_realm() {
            return None;
        }
        let mut resource = fs_path_resource(path);
        let (provenance, incomplete) = match self.follow_created_links(&mut resource, true)? {
            CreatedLinkReach::Followed {
                provenance,
                incomplete,
            } => (provenance, incomplete),
            CreatedLinkReach::Unbounded(provenance) => {
                return Some(CreatedSourceAlternatives::Unbounded(provenance));
            }
            CreatedLinkReach::TargetUnknown(_) => return None,
        };
        let members = match resource {
            ResourceExpr::Union { alternatives } => alternatives,
            resource => vec![resource],
        };
        let member_count = members.len();
        let paths = members
            .into_iter()
            .filter_map(|member| match member {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } if !crate::process_paths::is_per_process(&path) => Some(path),
                _ => None,
            })
            .collect::<Vec<_>>();
        let incomplete = incomplete || paths.len() < member_count;
        (!paths.is_empty()).then_some(CreatedSourceAlternatives::Bounded {
            paths,
            incomplete,
            provenance,
        })
    }

    /// Dispatch source reads under separate arms of a single execution.
    /// An unestablished target has its own arm and keeps its source gap.
    pub(crate) fn for_created_source_target(
        &mut self,
        path: &str,
        alternatives: &CreatedSourceAlternatives,
        mut analyze: impl FnMut(&mut Self, Option<&str>),
    ) {
        use effinterp_proto::{ByteSpan, Condition, ConditionKind};
        let CreatedSourceAlternatives::Bounded {
            paths, incomplete, ..
        } = alternatives
        else {
            analyze(self, None);
            return;
        };
        let ordinal = self.current_execution().0;
        let selection = format!("created link source selection: {path}");
        let arms = paths.len() + usize::from(*incomplete);
        let targets = paths
            .iter()
            .map(|path| Some(path.as_str()))
            .chain(incomplete.then_some(None));
        for (arm, target) in targets.enumerate() {
            let mut condition = Condition::from_source(
                &selection,
                ByteSpan {
                    start: 0,
                    end: selection.len() as u32,
                },
                ConditionKind::Branch,
                arm as u32,
                arms as u32,
                true,
                false,
            );
            if let Condition::Atom { atom } = &mut condition {
                atom.origin.ordinal = ordinal;
            }
            self.push_condition(condition);
            analyze(self, target);
            self.pop_condition();
        }
    }

    /// Rewrite `resource` to what the invocation's own link creations say it
    /// names, and return the creation evidence used. A link can name another
    /// link; a repeated name stops the chain (`ln -s a b; ln -s b a`), and a
    /// chain past [`CREATED_LINK_HOP_LIMIT`] leaves the resource unresolved,
    /// as the lookup fails with ELOOP.
    pub(crate) fn follow_created_aliases(&self, resource: &mut ResourceExpr) -> Vec<ProvenanceRef> {
        self.follow_created_aliases_before(resource, self.effects.len())
    }

    pub(super) fn follow_created_aliases_before(
        &self,
        resource: &mut ResourceExpr,
        end: usize,
    ) -> Vec<ProvenanceRef> {
        match self.follow_created_links_before(resource, end, true) {
            Some(CreatedLinkReach::Followed {
                provenance,
                incomplete,
            }) => {
                if incomplete {
                    *resource = crate::value::unresolved_resource("filesystem");
                }
                provenance
            }
            Some(CreatedLinkReach::Unbounded(provenance)) => provenance,
            // Where a final link's target was never known, the spelling
            // still names the link, as it does for a direct host lookup.
            Some(CreatedLinkReach::TargetUnknown(_)) | None => Vec::new(),
        }
    }

    /// Resolve content through names established by this invocation. A move
    /// carries an already-observed identity, so reaching one also tells the
    /// caller not to query the host's now-obsolete path state.
    pub(crate) fn follow_created_content_identity(
        &self,
        resource: &mut ResourceExpr,
    ) -> (Option<CreatedLinkReach>, Vec<ProvenanceRef>, bool) {
        if let Some((target, provenance)) = self.moved_content_identity(resource) {
            *resource = target;
            return (None, provenance, false);
        }
        let reach = self.follow_created_links(resource, true);
        if let Some((target, provenance)) = self.moved_content_identity(resource) {
            *resource = target;
            return (reach, provenance, false);
        }
        (reach, Vec::new(), true)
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
    /// created that name as a link to somewhere else, with the creation
    /// evidence. The path is `None` where the links name nothing the plan
    /// can state: a chain past [`CREATED_LINK_HOP_LIMIT`], which the kernel
    /// fails with ELOOP. Such a name is still a link the call made, never
    /// the file its spelling would name.
    pub(crate) fn created_alias_path(
        &self,
        path: &str,
    ) -> Option<(Option<String>, Vec<ProvenanceRef>)> {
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
            } => Some((Some(path), provenance)),
            ResourceExpr::Union { .. } | ResourceExpr::Unresolved { .. } => {
                Some((None, provenance))
            }
            _ => None,
        }
    }

    /// The [`effinterp_proto::unwalked_spelling`] of the literal relative
    /// path `text` used from the working directory `cwd`, which `cwd_node`
    /// selected, where the plan does not know that directory's path: the one
    /// `cd "$(mktemp -d)"` or `cd "$(cat dir)"` enters. Whatever directory
    /// that change entered stays the working directory until the next one,
    /// so one spelling from it names one file. The identity is the node that
    /// selected the working directory (the `cd`, or a wrapper's `-C`), which
    /// every later change replaces; the spelling starts with `.` and drops
    /// empty and `.` components, keeping `..`. `None` for a known working
    /// directory (its spelling resolves), an anchored path, or a working
    /// directory no node selected.
    ///
    /// This is the one rule for that identity: model operands
    /// (`models::common::operand_cwd_spelling`), extraction folders, shell
    /// redirections and sourced files all ask it.
    pub(crate) fn unknown_cwd_spelling(
        &self,
        cwd: Option<&ResourceExpr>,
        cwd_node: Option<ProvenanceRef>,
        platform: effinterp_proto::PathPlatform,
        text: &str,
    ) -> Option<String> {
        if !crate::paths::directory_change_uses_cwd(text, platform)
            || matches!(
                cwd,
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { .. }
                })
            )
        {
            return None;
        }
        let cwd_node = cwd_node?;
        let spelled = std::iter::once(".")
            .chain(
                text.split('/')
                    .filter(|component| !matches!(*component, "" | ".")),
            )
            .collect::<Vec<_>>()
            .join("/");
        Some(effinterp_proto::unwalked_spelling(
            &cwd_node.0.to_string(),
            self.link_change_count(),
            &spelled,
        ))
    }

    /// How many effects so far may have changed what a path resolves to: a
    /// link made, or any entry moved or removed. A spelling read before and
    /// after such a change may name two files
    /// ([`effinterp_proto::unwalked_spelling`]).
    pub(crate) fn link_change_count(&self) -> usize {
        self.effects
            .iter()
            .filter(|effect| match effect.operation.as_str() {
                "filesystem.move" | "filesystem.delete" => true,
                "filesystem.create" => {
                    effect.attributes.get("symlink")
                        == Some(&effinterp_proto::AttrValue::Bool(true))
                }
                _ => false,
            })
            .count()
    }

    /// The name a link creation among the first `before` effects carries for
    /// the destination `spelled` as its argv spells it: the entry, its
    /// parents resolved ([`Self::entry_named`]), or, for a link made inside a
    /// link the invocation made earlier, where that earlier link leads
    /// (`ln -s /tmp d && cd d && ln -s x a` makes `/tmp/a`). Every lookup
    /// that reads a link's argv back (`resource_transfer::created_alias_identity_of`,
    /// `created_link_target_spelling`) names the link with this, so each finds the
    /// creation where it was recorded.
    fn link_entry_named_in_realm(
        &self,
        spelled: &ResourceExpr,
        before: usize,
        realm: &ExecutionRealm,
    ) -> Option<ResourceExpr> {
        realm
            .is_host()
            .then(|| self.entry_named(spelled))
            .flatten()
            .or_else(|| {
                let mut followed = spelled.clone();
                matches!(
                    self.follow_created_links_before_in_realm(&mut followed, before, false, realm),
                    Some(CreatedLinkReach::Followed {
                        incomplete: false,
                        ..
                    })
                )
                .then_some(followed)
            })
    }

    /// The files a launch can run through links this invocation made.
    /// The executable read and launch both carry the link evidence, so
    /// `effects_share_argument` can still pair them.
    pub(crate) fn launched_alias_path(
        &mut self,
        path: &str,
    ) -> Option<(ResourceExpr, Vec<ProvenanceRef>)> {
        let mut resource = fs_path_resource(path);
        let reach = self.follow_created_links(&mut resource, true)?;
        if matches!(reach, CreatedLinkReach::TargetUnknown(_))
            || matches!(&resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } if crate::process_paths::is_per_process(path))
        {
            return None;
        }
        let provenance = self.created_link_provenance(reach);
        Some((resource, provenance))
    }

    /// Mark the evidence shared by a link use and its content-flow peers.
    pub(crate) fn created_link_provenance(
        &mut self,
        reach: CreatedLinkReach,
    ) -> Vec<ProvenanceRef> {
        let (mut provenance, model) = match reach {
            CreatedLinkReach::Followed {
                provenance,
                incomplete,
            } => {
                if incomplete {
                    use effinterp_proto::{
                        Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel,
                        Domain,
                    };
                    self.boundary_with_coverage(
                        Boundary {
                            reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
                            class: BoundaryClass::Unresolved,
                            scope: BoundaryScope::Invocation,
                            domains: vec![Domain::new("filesystem")],
                            affected_resource: None,
                            callee: None,
                            provenance: provenance.clone(),
                            limit: None,
                            detail: Some("created link target unresolved in an alternative".into()),
                        },
                        CoverageLevel::Partial,
                    );
                }
                (provenance, crate::FOLLOWED_CREATED_LINK_MODEL)
            }
            CreatedLinkReach::Unbounded(nodes) => (nodes, crate::UNBOUNDED_CREATED_LINK_MODEL),
            CreatedLinkReach::TargetUnknown(_) => return Vec::new(),
        };
        let model = self.node(
            effinterp_proto::ProvenanceKind::ModelApplication {
                model: model.into(),
            },
            &provenance,
        );
        provenance.push(model);
        provenance
    }

    /// What `effect`, the link creation at slot `index` as the caller reads it
    /// ([`Self::link_landed_at`]), physically names: its stored
    /// text spelled from the link's folder (`transferred_to`'s, once a move
    /// or link-preserving copy put it there), a hard link's operand from the cwd
    /// ([`crate::resource_transfer::created_link_target_spelling`]), resolved through
    /// the host's links ([`Self::link_spelling_target`]). `lexical`, the
    /// target with its `..` collapsed, stands for a creation that stores no
    /// text Nah knows: a hard link bound to the file it links (`cp -l`)
    /// names what its source read already resolved. `None` where the link
    /// leads nowhere the plan can state.
    fn physical_link_target_of(
        &self,
        index: usize,
        effect: &effinterp_proto::Effect,
        lexical: ResourceExpr,
        transferred_to: Option<&ResourceExpr>,
        entry_named: &dyn Fn(&ResourceExpr) -> Option<ResourceExpr>,
    ) -> Option<ResourceExpr> {
        let landed_at = transferred_to.unwrap_or(&effect.resource);
        let Some(spelling) = self.link_creation_execution(index).and_then(|execution| {
            crate::resource_transfer::created_link_target_spelling(
                self.link_creator_effect(index)?,
                execution,
                entry_named,
                landed_at,
            )
        }) else {
            // Without stored link text, transferring across directories may
            // change the meaning of a relative target the plan could not recover.
            if let Some(transferred_to) = transferred_to
                && let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: from },
                } = &effect.resource
                && let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: to },
                } = transferred_to
                && crate::paths::parent_dir(from) != crate::paths::parent_dir(to)
            {
                return None;
            }
            return Some(lexical);
        };
        self.link_spelling_target(index, &spelling)
    }

    /// The path a link's target spelled from the root (`/w/p/../t`) names,
    /// as the kernel resolves it: through the host's links and the links
    /// this invocation made ([`crate::models::common::link_target_resource`]).
    /// The walk asks what each link on the way names, so the creation at
    /// slot `index` is marked while it runs and a link whose text runs
    /// through itself names nothing.
    fn link_spelling_target(&self, index: usize, spelling: &str) -> Option<ResourceExpr> {
        if self.resolving_link_targets.borrow().contains(&index) {
            return None;
        }
        self.resolving_link_targets.borrow_mut().push(index);
        let target = crate::models::common::link_target_resource(self, spelling);
        self.resolving_link_targets.borrow_mut().pop();
        target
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

    /// The link the latest change among the first `end` effects at exactly
    /// `resource` made there, and the resource it names, where every
    /// alternative of the call this use can run in agrees on one link
    /// ([`Self::created_link_readings`]). The target is `None` where the
    /// plan cannot name it, or where alternatives leave different links, or
    /// a link in one and none in another. `None` where no alternative
    /// leaves a link the call made.
    fn created_link_at(
        &self,
        resource: &ResourceExpr,
        end: usize,
    ) -> Option<(Option<ResourceExpr>, Vec<ProvenanceRef>)> {
        let (readings, provenance) = self.created_link_readings(resource, end)?;
        Some((agreed_link_target(&readings), provenance))
    }

    /// What stands at exactly `resource` in each alternative of the call
    /// this use can run in, as the latest change among the first `end`
    /// effects there leaves it, and the creation evidence. `None` where no
    /// alternative leaves a link the call made.
    ///
    /// Where the latest change may not have run when this use runs, or may
    /// have landed elsewhere ([`Self::link_landing`]), what stood before it
    /// is another alternative: a step that races the use, as background
    /// work does, names nothing the plan can state, and a change the use
    /// can run without (one branch of an `if`, a loop that may not iterate)
    /// leaves whatever the plan or the host had there before. What a link
    /// meets where it is made decides whether it stands
    /// ([`Self::readings_where_link_made`]).
    fn created_link_readings(&self, resource: &ResourceExpr, end: usize) -> Option<NameReadings> {
        self.created_link_readings_in_realm(resource, end, self.current_realm())
    }

    fn created_link_readings_in_realm(
        &self,
        resource: &ResourceExpr,
        end: usize,
        realm: ExecutionRealm,
    ) -> Option<NameReadings> {
        self.shared_link_readings(resource, end, realm, None)
    }

    /// [`Self::created_link_readings_within`] from a fresh reading of
    /// `resource` before slot `end`, answered once per outermost query
    /// ([`NameHistoryCache`]): every later transfer asks again about the
    /// sources of the earlier ones.
    fn shared_link_readings(
        &self,
        resource: &ResourceExpr,
        end: usize,
        realm: ExecutionRealm,
        transferred_to: Option<&ResourceExpr>,
    ) -> Option<NameReadings> {
        let _scope = self.name_history_scope();
        if let Some(known) =
            self.name_history
                .borrow()
                .readings(resource, end, &realm, transferred_to)
        {
            return known.clone();
        }
        let answer = self.created_link_readings_within(
            resource,
            end,
            &mut ReadingMemo {
                realm: realm.clone(),
                transferred_to,
                root_end: end,
                ..Default::default()
            },
        );
        self.name_history.borrow_mut().readings.push(SharedReading {
            resource: resource.clone(),
            end,
            realm,
            transferred_to: transferred_to.cloned(),
            answer: answer.clone(),
        });
        answer
    }

    /// Opens a scope that shares name-history answers until the outermost
    /// scope closes. The builder cannot change while `&self` is borrowed, so
    /// the answers hold for the whole outermost query.
    fn name_history_scope(&self) -> NameHistoryScope<'_> {
        self.name_history.borrow_mut().depth += 1;
        NameHistoryScope {
            cache: &self.name_history,
        }
    }

    /// [`Self::created_link_readings`], each answer for one `end` kept in
    /// `memo`: the alternatives before a change and the entry a failed link
    /// meets each ask about an earlier `end` at the same name, which every
    /// later change asks again.
    fn created_link_readings_within(
        &self,
        resource: &ResourceExpr,
        end: usize,
        memo: &mut ReadingMemo<'_>,
    ) -> Option<NameReadings> {
        if let Some(known) = memo.answers.get(&end) {
            return known.clone();
        }
        let readings = self.created_link_readings_uncached(resource, end, memo);
        memo.answers.insert(end, readings.clone());
        readings
    }

    fn created_link_readings_uncached(
        &self,
        resource: &ResourceExpr,
        end: usize,
        memo: &mut ReadingMemo<'_>,
    ) -> Option<NameReadings> {
        let (change, certain, changed_before) =
            self.latest_name_change_in_realm(resource, end, &memo.realm)?;
        let latest = change.index();
        if let NameChange::Transferred {
            sources,
            landing_certain,
            ..
        } = change
        {
            let transferred_to = memo.transferred_to.unwrap_or(resource);
            let mut readings = Vec::new();
            let mut provenance = self.effects[latest].provenance.clone();
            for source in sources {
                let TransferredName::Known {
                    source,
                    before,
                    realm,
                } = source
                else {
                    return Some((vec![NameReading::Unbounded], provenance));
                };
                if let Some((source_readings, source_provenance)) =
                    self.shared_link_readings(&source, before, realm, Some(transferred_to))
                {
                    for reading in source_readings {
                        add_name_reading(&mut readings, reading);
                    }
                    provenance.extend(source_provenance);
                    if name_readings_unbounded(&readings) {
                        return Some((vec![NameReading::Unbounded], provenance));
                    }
                }
            }
            if readings.is_empty() {
                if certain {
                    return None;
                }
                let (mut readings, provenance) =
                    self.created_link_readings_within(resource, latest, memo)?;
                add_name_reading(&mut readings, NameReading::AsSpelled);
                return Some((readings, provenance));
            }
            if !certain {
                if changed_before || !landing_certain {
                    match self.created_link_readings_within(resource, latest, memo) {
                        Some((earlier, earlier_provenance)) => {
                            let agreed = earlier.iter().all(|reading| readings.contains(reading));
                            for reading in earlier {
                                add_name_reading(&mut readings, reading);
                            }
                            if !agreed {
                                provenance.extend(earlier_provenance);
                            }
                        }
                        None => add_name_reading(&mut readings, NameReading::AsSpelled),
                    }
                } else if self.host_entry_state_in_realm(&self.effects[latest], &memo.realm)
                    != HostEntry::Missing
                    && !self.name_changes_cover_all_paths_in_realm(
                        resource,
                        memo.root_end,
                        &memo.realm,
                    )
                {
                    add_name_reading(&mut readings, NameReading::AsSpelled);
                }
            }
            if name_readings_unbounded(&readings) {
                return Some((vec![NameReading::Unbounded], provenance));
            }
            return Some((readings, provenance));
        }
        let landed = self.link_landed_at(latest, resource);
        let landed_surely = self.link_landing(latest, resource) == Some(LinkLanding::Surely);
        let Some((target, made_provenance)) = crate::resource_transfer::created_alias_identity_of(
            &landed,
            self.link_creator_effect(latest).unwrap_or(&landed),
            &self.effects[..end],
            self.link_creation_execution(latest),
            &self.transfer_bindings,
            latest,
            &|spelled, before| self.creator_link_entry_named(latest, spelled, before),
        ) else {
            // A removal, rename or other creation leaves no link the call
            // made; where the use can run without it, an earlier link may
            // stand.
            if certain {
                return None;
            }
            let (mut readings, provenance) =
                self.created_link_readings_within(resource, latest, memo)?;
            add_name_reading(&mut readings, NameReading::AsSpelled);
            return Some((readings, provenance));
        };
        let target = target.and_then(|target| {
            self.physical_link_target_of(latest, &landed, target, memo.transferred_to, &|spelled| {
                self.creator_link_entry_named(latest, spelled, latest)
            })
        });
        let mut provenance = Vec::new();
        let mut readings =
            self.readings_where_link_made(resource, latest, latest, &target, &mut provenance, memo);
        provenance.extend(made_provenance);
        let racing = self
            .source_hazards_at_current_stage()
            .any(|hazard| hazard.changes_identity && &hazard.resource == resource);
        if racing {
            return Some((vec![NameReading::Link(None)], provenance));
        }
        if !certain {
            // What the host showed at the name, where no earlier change of
            // the plan stands between.
            if changed_before || !landed_surely {
                match self.created_link_readings_within(resource, latest, memo) {
                    Some((earlier, earlier_provenance)) => {
                        let agreed = earlier.iter().all(|reading| readings.contains(reading));
                        for reading in earlier {
                            add_name_reading(&mut readings, reading);
                        }
                        if !agreed {
                            provenance.extend(earlier_provenance);
                        }
                    }
                    None => add_name_reading(&mut readings, NameReading::AsSpelled),
                }
            } else if self.host_entry_state_in_realm(&landed, &memo.realm) != HostEntry::Missing
                && !self.name_changes_cover_all_paths_in_realm(resource, memo.root_end, &memo.realm)
            {
                add_name_reading(&mut readings, NameReading::AsSpelled);
            }
        }
        if name_readings_unbounded(&readings) {
            return Some((vec![NameReading::Unbounded], provenance));
        }
        (readings != [NameReading::AsSpelled]).then_some((readings, provenance))
    }

    /// What stands at `resource` where the link creation at slot `link`
    /// ran, as the entry it met there decides: the latest change before
    /// slot `before` that may have taken effect by then, or, where none
    /// did, what the host showed. No link replaces a directory, forced or
    /// not (one the host showed, or one `mkdir` made there), and one made
    /// without `--force` over another entry fails (EEXIST), so that entry
    /// stays: the link an earlier creation made, or an entry that reads as
    /// spelled. A change that only may have run before the link leaves
    /// each alternative: the outcome over it, and the outcome over what
    /// stood before it. Evidence of a link that stays standing joins
    /// `provenance`.
    fn readings_where_link_made(
        &self,
        resource: &ResourceExpr,
        link: usize,
        before: usize,
        target: &Option<ResourceExpr>,
        provenance: &mut Vec<ProvenanceRef>,
        memo: &mut ReadingMemo<'_>,
    ) -> Vec<NameReading> {
        let change = &self.effects[link];
        let forced =
            change.attributes.get("force") == Some(&effinterp_proto::AttrValue::Bool(true));
        // A change in an arm the link never runs with leaves the host's
        // entry in place, so it neither hides that entry nor stands in for
        // it.
        let Some(occupant) = self.latest_change_before_link(resource, link, before) else {
            return match self
                .host_entry_state_in_realm(&self.link_landed_at(link, resource), &memo.realm)
            {
                HostEntry::Present(effinterp_proto::PathKind::Directory) => {
                    vec![NameReading::AsSpelled]
                }
                HostEntry::Present(_) if !forced => vec![NameReading::AsSpelled],
                HostEntry::Missing | HostEntry::Present(_) | HostEntry::Unknown => {
                    vec![NameReading::Link(target.clone())]
                }
            };
        };
        let earlier = &self.effects[occupant];
        let mut readings = match earlier.operation.as_str() {
            "filesystem.delete" | "filesystem.move" => vec![NameReading::Link(target.clone())],
            "filesystem.create"
                if earlier.attributes.get("directory")
                    == Some(&effinterp_proto::AttrValue::Bool(true)) =>
            {
                vec![NameReading::AsSpelled]
            }
            _ if forced => vec![NameReading::Link(target.clone())],
            _ => {
                let kept = self
                    .latest_name_change_in_realm(resource, occupant + 1, &memo.realm)
                    .is_some_and(|(change, _, _)| change.index() == occupant)
                    .then(|| self.created_link_readings_within(resource, occupant + 1, memo))
                    .flatten();
                match kept {
                    Some((kept, kept_provenance)) => {
                        provenance.extend(kept_provenance);
                        kept
                    }
                    None => vec![NameReading::AsSpelled],
                }
            }
        };
        if !self.surely_runs_before_link(occupant, link) {
            for reading in
                self.readings_where_link_made(resource, link, occupant, target, provenance, memo)
            {
                add_name_reading(&mut readings, reading);
            }
        }
        readings
    }

    /// Whether the change at slot `earlier` has run whenever the link
    /// creation at slot `link` runs, as [`Self::runs_before_current_use`]
    /// reads it for the link's own condition.
    fn surely_runs_before_link(&self, earlier: usize, link: usize) -> bool {
        self.runs_before_current_use(earlier, self.effects[link].condition.as_ref())
    }

    /// The slot of the latest effect before slot `before` at exactly
    /// `resource` that changes what stands there
    /// ([`crate::resource_transfer::changes_stored_identity`]) and may have
    /// taken effect when the link creation at slot `link` is made: a
    /// content write or creation leaves an entry, a delete or a move's
    /// record of the source it vacates leaves none. An effect in an arm the
    /// link's own arm excludes, or one whose failure the link runs on,
    /// never stands before it ([`Self::change_may_precede`]). `None` where
    /// no such effect names it, so what the host showed stands.
    fn latest_change_before_link(
        &self,
        resource: &ResourceExpr,
        link: usize,
        before: usize,
    ) -> Option<usize> {
        self.effects[..before]
            .iter()
            .enumerate()
            .rev()
            .filter(|(index, _)| {
                self.name_change_in_realm(*index, resource, &self.effects[link].realm)
                    .is_some()
            })
            .find(|(index, _)| self.change_may_precede(*index, link))
            .map(|(index, _)| index)
    }

    /// Whether the effect at slot `index` can leave an invocation-created
    /// link: a symbolic or hard-link creation, or a write paired to a source
    /// read that preserves the link entry.
    fn may_make_link(&self, index: usize) -> bool {
        self.may_make_link_in_realm(index, &self.current_realm())
    }

    fn may_make_link_in_realm(&self, index: usize, realm: &ExecutionRealm) -> bool {
        if self.effects[index].realm != *realm {
            return false;
        }
        if let Some(answer) = self.cached_link_making_effect(index) {
            return answer;
        }
        self.may_make_link_within(index, realm, &mut vec![None; self.effects.len()])
    }

    /// [`Self::may_make_link`] with each earlier transfer answered once.
    /// A transfer can contain another transfer's landing, so following that
    /// history recursively without this cache repeats the same prefix for
    /// every later move.
    fn may_make_link_within(
        &self,
        index: usize,
        realm: &ExecutionRealm,
        memo: &mut [Option<bool>],
    ) -> bool {
        if let Some(answer) = memo[index] {
            return answer;
        }
        if self.effects[index].realm != *realm {
            return false;
        }
        if let Some(answer) = self.cached_link_making_effect(index) {
            memo[index] = Some(answer);
            return answer;
        }
        let effect = &self.effects[index];
        let answer = self
            .move_sources(index)
            .or_else(|| self.link_copy_sources(index))
            .is_some_and(|sources| self.transfer_sources_may_be_link_within(&sources, memo))
            || effect.operation.as_str() == "filesystem.create"
                && (effect.attributes.get("symlink")
                    == Some(&effinterp_proto::AttrValue::Bool(true))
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
                        .any(|binding| binding.destination as usize == index));
        memo[index] = Some(answer);
        let mut cached = self.link_making_effects.borrow_mut();
        if cached.len() <= index {
            cached.resize(index + 1, None);
        }
        cached[index] = Some(answer);
        answer
    }

    /// Whether any of the first `end` effects, in any realm, may leave a link
    /// entry ([`Self::may_make_link`]). Without one no name the plan reads
    /// leads through a link the call made, so a created-link walk has
    /// nothing to follow. Most calls make no link, while every path a
    /// launch or operand names asks, so the link-free prefix is kept
    /// (`link_free_effects`) and only later effects are asked.
    fn effects_may_make_link(&self, end: usize) -> bool {
        let mut checked = self.link_free_effects.get();
        while checked < end {
            if self.may_make_link_in_realm(checked, &self.effects[checked].realm) {
                self.link_free_effects.set(checked);
                return true;
            }
            checked += 1;
        }
        self.link_free_effects
            .set(checked.max(self.link_free_effects.get()));
        false
    }

    fn cached_link_making_effect(&self, index: usize) -> Option<bool> {
        self.link_making_effects
            .borrow()
            .get(index)
            .copied()
            .flatten()
    }

    /// Whether the change at slot `index` changes what stands at exactly
    /// `resource`: the entry it recorded, or, for a link creation, a place
    /// it only may have landed ([`Self::link_landing`]).
    fn change_names(&self, index: usize, resource: &ResourceExpr) -> bool {
        &self.effects[index].resource == resource
            || self.may_make_link(index) && self.link_landing(index, resource).is_some()
    }

    /// Whether the link creation at slot `index` put its link at exactly
    /// `resource`: surely, where it recorded that entry and no other place
    /// it may have landed; maybe, where it recorded a union of paths that
    /// holds `resource` (a link made beneath a link whose target differs
    /// by alternative), or where it was placed inside a destination that
    /// only may be a directory ([`Self::note_uncertain_link_landing`]) and
    /// `resource` is either that destination or the entry inside it.
    /// `None` where it never put its link there.
    fn link_landing(&self, index: usize, resource: &ResourceExpr) -> Option<LinkLanding> {
        let recorded = &self.effects[index].resource;
        let elsewhere = self.uncertain_link_landing(index);
        if recorded == resource {
            return Some(match elsewhere {
                Some(_) => LinkLanding::Maybe,
                None => LinkLanding::Surely,
            });
        }
        let in_union = matches!(recorded, ResourceExpr::Union { alternatives }
            if alternatives.contains(resource));
        (in_union || elsewhere == Some(resource)).then_some(LinkLanding::Maybe)
    }

    /// The link creation at slot `index` as it reads at `resource`, one
    /// place it may have landed ([`Self::link_landing`]): the recorded
    /// effect where that is its entry, or the same creation named
    /// `resource`. The renamed copy keeps no spelling of the recorded entry,
    /// so the host is asked about `resource` itself.
    fn link_landed_at(&self, index: usize, resource: &ResourceExpr) -> effinterp_proto::Effect {
        let mut landed = self.effects[index].clone();
        if &landed.resource != resource {
            landed.resource = resource.clone();
            landed
                .attributes
                .remove(crate::models::common::SPELLED_PATH);
        }
        landed
    }

    /// Every place the link creation at slot `index` may have put its
    /// link ([`Self::link_landing`]): its recorded entry, each path of a
    /// recorded union, and where it stands if the destination it was
    /// placed inside is no directory.
    fn link_landings(&self, index: usize) -> Vec<&ResourceExpr> {
        let recorded = &self.effects[index].resource;
        let mut landings = match recorded {
            ResourceExpr::Union { alternatives } => alternatives.iter().collect(),
            recorded => vec![recorded],
        };
        landings.extend(self.uncertain_link_landing(index));
        landings
    }

    /// The name the link creation at slot `index` stands at where the
    /// destination it was placed inside is no directory, as recorded by
    /// [`Self::note_uncertain_link_landing`].
    fn uncertain_link_landing(&self, index: usize) -> Option<&ResourceExpr> {
        self.uncertain_link_landings
            .iter()
            .find(|(slot, _)| *slot == index)
            .map(|(_, destination)| destination)
    }

    /// Record that the link creation at slot `slot` was placed inside
    /// `destination`, which only may be a directory when it runs: an
    /// earlier step that may not have run made it (`[ -e m ] && mkdir h;
    /// ln -s ~ h`). Where that step did not run, the link stands at
    /// `destination` itself, so a later use of the name meets it in that
    /// alternative ([`Self::created_link_readings`]). A destination where a
    /// link the call made may stand is left as placed: that link, where it
    /// leads to a directory, takes the new one inside it too, which the
    /// plan cannot tell apart per alternative.
    pub(crate) fn note_uncertain_link_landing(&mut self, slot: usize, destination: ResourceExpr) {
        if self.may_make_link(slot) && self.created_link_readings(&destination, slot).is_none() {
            self.uncertain_link_landings.push((slot, destination));
        }
    }

    /// The latest change among the first `end` effects that decides what
    /// stands at `resource`: one at that name, or a move that carries the
    /// corresponding source entry there. Returns whether it surely ran and
    /// landed there when this use runs, and whether an earlier such change
    /// exists. A change in the other arm of an `if`, `case` or `&&`/`||`
    /// list this use is in never runs with it.
    fn latest_name_change(
        &self,
        resource: &ResourceExpr,
        end: usize,
    ) -> Option<(NameChange, bool, bool)> {
        self.latest_name_change_in_realm(resource, end, &self.current_realm())
    }

    fn latest_name_change_in_realm(
        &self,
        resource: &ResourceExpr,
        end: usize,
        realm: &ExecutionRealm,
    ) -> Option<(NameChange, bool, bool)> {
        let changes = self.effects[..end]
            .iter()
            .enumerate()
            .filter_map(|(index, _)| self.name_change_in_realm(index, resource, realm))
            .collect::<Vec<_>>();
        // Composing the walk's condition is costly; most changes carry none.
        let current = changes
            .iter()
            .any(|change| self.effects[change.index()].condition.is_some())
            .then(|| self.current_condition())
            .flatten();
        let mut changes = changes
            .into_iter()
            .filter(|change| !self.excluded_from_current_use(change.index(), current.as_ref()));
        let latest = changes.next_back()?;
        let changed_before = changes.next_back().is_some();
        let index = latest.index();
        let lands_surely = self.name_change_lands_surely(&latest, resource, realm);
        Some((
            latest,
            lands_surely && self.runs_before_current_use(index, current.as_ref()),
            changed_before,
        ))
    }

    /// Whether changes at `resource` cover every path to the current use
    /// through exhaustive branch arms. This distinguishes one conditional
    /// change, whose skipped path reads the old name, from an `if` or `case`
    /// whose every arm leaves a created link there.
    fn name_changes_cover_all_paths_in_realm(
        &self,
        resource: &ResourceExpr,
        end: usize,
        realm: &ExecutionRealm,
    ) -> bool {
        let current = self.current_condition();
        let changes = self.effects[..end]
            .iter()
            .enumerate()
            .filter_map(|(index, effect)| {
                self.name_change_in_realm(index, resource, realm)?;
                (!self.excluded_from_current_use(index, current.as_ref())).then_some(effect)
            })
            .collect::<Vec<_>>();
        if changes.iter().any(|effect| effect.condition.is_none()) {
            return true;
        }
        let conditions = changes
            .iter()
            .filter_map(|effect| effect.condition.as_ref())
            .collect::<Vec<_>>();
        let branch_terms = conditions
            .iter()
            .map(|condition| crate::condition_coverage::exhaustive_branch_arms(condition))
            .collect::<Option<Vec<_>>>();
        branch_terms.is_some_and(|terms| crate::condition_coverage::branch_arms_cover_paths(&terms))
            || crate::condition_coverage::short_circuit_fallback_covers_paths(&conditions)
    }

    /// How the effect at `index` can change the entry at `resource`. A move
    /// destination carries the corresponding source path, including a
    /// suffix beneath a moved or copied folder. When the destination's
    /// initial kind is unavailable, both direct and directory-placement
    /// landings remain possible and neither is certain.
    fn name_change_in_realm(
        &self,
        index: usize,
        resource: &ResourceExpr,
        realm: &ExecutionRealm,
    ) -> Option<NameChange> {
        if self.effects[index].realm != *realm {
            return None;
        }
        if let Some(sources) = self.move_sources(index) {
            return self.transferred_name_change(index, resource, sources, realm);
        }
        if let Some(sources) = self.link_copy_sources(index) {
            return self.transferred_name_change(index, resource, sources, realm);
        }
        (crate::resource_transfer::changes_stored_identity(&self.effects[index])
            && self.change_names(index, resource))
        .then_some(NameChange::Direct { index })
    }

    fn transferred_name_change(
        &self,
        index: usize,
        resource: &ResourceExpr,
        transfer_sources: Vec<TransferSource>,
        realm: &ExecutionRealm,
    ) -> Option<NameChange> {
        let Some(paths) = concrete_fs_paths(resource) else {
            if !self.transfer_may_carry_link(index) {
                return None;
            }
            return Some(NameChange::Transferred {
                index,
                sources: vec![TransferredName::Unbounded],
                landing_certain: false,
            });
        };
        let [path] = paths.as_slice() else {
            if !self.transfer_may_carry_link(index) {
                return None;
            }
            return Some(NameChange::Transferred {
                index,
                sources: vec![TransferredName::Unbounded],
                landing_certain: false,
            });
        };
        let Some(destinations) = concrete_fs_paths(&self.effects[index].resource) else {
            if !landing_may_hold_path(&self.effects[index].resource, &transfer_sources, path)
                || !self.transfer_may_carry_link(index)
            {
                return None;
            }
            return Some(NameChange::Transferred {
                index,
                sources: vec![TransferredName::Unbounded],
                landing_certain: false,
            });
        };

        let mut landing_certain = destinations.len() == 1;
        let mut sources = Vec::new();
        for destination in destinations {
            let renames = self.transfer_renames_onto(&destination, index, realm);
            landing_certain &= renames.is_some();
            for transfer_source in &transfer_sources {
                let TransferSource::Known {
                    source,
                    before,
                    realm,
                } = transfer_source
                else {
                    if path_beneath(path, &destination).is_some_and(|suffix| {
                        renames != Some(false) || renames != Some(true) && !suffix.is_empty()
                    }) {
                        add_transferred_name(&mut sources, TransferredName::Unbounded);
                    }
                    continue;
                };
                let Some(source_paths) = concrete_fs_paths(source) else {
                    if path_beneath(path, &destination).is_some_and(|suffix| {
                        renames != Some(false) || renames != Some(true) && !suffix.is_empty()
                    }) {
                        add_transferred_name(&mut sources, TransferredName::Unbounded);
                    }
                    continue;
                };
                for source_path in source_paths {
                    if renames != Some(false)
                        && let Some(suffix) = path_beneath(path, &destination)
                    {
                        add_transferred_name(
                            &mut sources,
                            TransferredName::Known {
                                source: fs_path_resource(&join_path(&source_path, suffix)),
                                before: *before,
                                realm: realm.clone(),
                            },
                        );
                    }
                    let Some(entry) = source_path.trim_end_matches('/').rsplit('/').next() else {
                        add_transferred_name(&mut sources, TransferredName::Unbounded);
                        continue;
                    };
                    let placed_at = format!("{}/{}", destination.trim_end_matches('/'), entry);
                    if renames != Some(true)
                        && let Some(suffix) = path_beneath(path, &placed_at)
                    {
                        add_transferred_name(
                            &mut sources,
                            TransferredName::Known {
                                source: fs_path_resource(&join_path(&source_path, suffix)),
                                before: *before,
                                realm: realm.clone(),
                            },
                        );
                    }
                }
            }
        }

        if self.transfer_has_no_clobber(index) {
            match self.created_link_readings_in_realm(resource, index, realm.clone()) {
                Some((readings, _))
                    if readings
                        .iter()
                        .all(|reading| matches!(reading, NameReading::Link(_))) =>
                {
                    return None;
                }
                Some(_) => landing_certain = false,
                None => {
                    let mut landed = self.effects[index].clone();
                    landed.resource = resource.clone();
                    landed
                        .attributes
                        .remove(crate::models::common::SPELLED_PATH);
                    match self.host_entry_state_in_realm(&landed, realm) {
                        HostEntry::Present(_) => return None,
                        HostEntry::Unknown => landing_certain = false,
                        HostEntry::Missing => {}
                    }
                }
            }
        }
        (!sources.is_empty()).then_some(NameChange::Transferred {
            index,
            sources,
            landing_certain,
        })
    }

    fn name_change_lands_surely(
        &self,
        change: &NameChange,
        resource: &ResourceExpr,
        realm: &ExecutionRealm,
    ) -> bool {
        match change {
            NameChange::Direct { index } => {
                !self.may_make_link_in_realm(*index, realm)
                    || self.link_landing(*index, resource) == Some(LinkLanding::Surely)
            }
            NameChange::Transferred {
                landing_certain, ..
            } => *landing_certain,
        }
    }

    /// Whether `change` cannot have taken effect when the command being
    /// modeled now runs. Their launch lines decide branch exclusion even
    /// when separate command executions carry the two effects.
    fn excluded_from_current_use(
        &self,
        change: usize,
        current: Option<&effinterp_proto::Condition>,
    ) -> bool {
        if self.effects[change].condition.is_none() || current.is_none() {
            return false;
        }
        !self.change_may_precede_current_use(change)
    }

    /// Whether the directory creations this invocation recorded at the host
    /// path `path` or beneath it (`mkdir -p` makes the names above) leave a
    /// directory there for the command being modeled now: surely, where one
    /// has run whenever the command does; maybe, where some creation may
    /// have run before it; or not. One in an arm that excludes the current
    /// command, or one whose failure alone lets the current command run,
    /// made nothing it meets (`if c; then mkdir h; else ln -s ~ h; fi`: the
    /// `ln` finds no `h`). `None` where no such creation is recorded.
    pub(crate) fn directory_creation_before_current_use(
        &self,
        path: &str,
    ) -> Option<DirectoryCreation> {
        let current = self.current_condition();
        let beneath = format!("{}/", path.trim_end_matches('/'));
        let mut creations = self
            .effects
            .iter()
            .enumerate()
            .filter(|(_, effect)| {
                effect.operation.as_str() == "filesystem.create"
                    && effect.attributes.get("directory")
                        == Some(&effinterp_proto::AttrValue::Bool(true))
                    && matches!(&effect.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path: made },
                    } if made == path || made.starts_with(&beneath))
            })
            .peekable();
        creations.peek()?;
        let mut made = DirectoryCreation::None;
        for (index, _) in creations {
            if self.excluded_from_current_use(index, current.as_ref())
                || self.current_use_runs_only_after_failure_of(index)
            {
                continue;
            }
            if self.runs_before_current_use(index, current.as_ref()) {
                return Some(DirectoryCreation::Surely);
            }
            made = DirectoryCreation::Maybe;
        }
        Some(made)
    }

    /// Where a use of the host path `path` leads when this invocation has
    /// surely made it a link before the use, to a target the plan names;
    /// `None` where it may not have (see [`Self::created_link_at`]).
    pub(crate) fn surely_created_link_target(&self, path: &str) -> Option<String> {
        self.surely_created_link(path).map(|link| link.target)
    }

    /// The link this invocation surely made at the host path `path` before
    /// the use, as [`Self::surely_created_link_target`] finds it, with the
    /// slot of the effect that made it and what it names spelled before
    /// its `..` components collapse
    /// ([`crate::resource_transfer::created_link_target_spelling`]).
    pub(crate) fn surely_created_link(&self, path: &str) -> Option<CreatedLink> {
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
            let (change, certain, _) = self.latest_name_change(&resource, end)?;
            let latest = change.index();
            self.may_make_link(latest).then_some(())?;
            match self.created_link_at(&resource, end)? {
                (
                    Some(ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    }),
                    _,
                ) if certain => {
                    let landed = self.link_landed_at(latest, &resource);
                    let execution = self.link_creation_execution(latest);
                    let made_by_ln = execution.is_some_and(|execution| {
                        matches!(&execution.subject, effinterp_proto::Subject::Exec { argv, .. }
                            if argv.first().and_then(|head| head.rsplit('/').next()) == Some("ln"))
                    });
                    let directly_created =
                        self.effects[latest].operation.as_str() == "filesystem.create";
                    let spelling = execution
                        .and_then(|execution| {
                            crate::resource_transfer::created_link_target_spelling(
                                self.link_creator_effect(latest).unwrap_or(&landed),
                                execution,
                                &|spelled| self.creator_link_entry_named(latest, spelled, latest),
                                &landed.resource,
                            )
                        })
                        // A hard link bound to the file it links (`cp -l`)
                        // names the path its source read already resolved.
                        .or_else(|| (directly_created && !made_by_ln).then(|| path.clone()));
                    Some(CreatedLink {
                        target: path,
                        slot: latest,
                        spelling,
                    })
                }
                _ => None,
            }
        })
    }

    /// Whether a link this invocation made stands at the host path `path`
    /// or names it: an `ln` or `cp -l` whose name is `path`, or whose
    /// target is. A hard link whose target the plan cannot name may share
    /// any file's bytes, so it counts for every path.
    pub(crate) fn names_created_link(&self, path: &str) -> bool {
        let resource = ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath {
                path: path.to_string(),
            },
        };
        let end = self.effects.len();
        let named = self.entry_named_if_changed(&resource, end);
        (0..end)
            .filter(|index| self.may_make_link(*index))
            .any(|index| {
                let effect = &self.effects[index];
                if effect.resource == resource
                    || named.as_ref() == Some(&effect.resource)
                    || self.link_landing(index, &resource).is_some()
                {
                    return true;
                }
                let landed = self.link_landed_at(index, &effect.resource);
                let target = crate::resource_transfer::created_alias_identity_of(
                    &landed,
                    self.link_creator_effect(index).unwrap_or(&landed),
                    &self.effects[..end],
                    self.link_creation_execution(index),
                    &self.transfer_bindings,
                    index,
                    &|spelled, before| self.creator_link_entry_named(index, spelled, before),
                )
                .and_then(|(target, _)| target)
                .and_then(|target| {
                    self.physical_link_target_of(index, &landed, target, None, &|spelled| {
                        self.creator_link_entry_named(index, spelled, index)
                    })
                });
                let symbolic = effect.attributes.get("symlink")
                    == Some(&effinterp_proto::AttrValue::Bool(true));
                match target {
                    Some(target) => target == resource || named.as_ref() == Some(&target),
                    None => !symbolic,
                }
            })
    }

    /// [`Self::entry_named`] of `resource`, asked only where one of the
    /// first `end` effects may make a link at a name with the same last
    /// component: naming the entry asks the host about every ancestor, and
    /// no link can have been made at that entry otherwise.
    fn entry_named_if_changed(&self, resource: &ResourceExpr, end: usize) -> Option<ResourceExpr> {
        self.entry_named_if_changed_in_realm(resource, end, &self.current_realm())
    }

    fn entry_named_if_changed_in_realm(
        &self,
        resource: &ResourceExpr,
        end: usize,
        realm: &ExecutionRealm,
    ) -> Option<ResourceExpr> {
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
            .any(|(index, _)| {
                self.may_make_link_in_realm(index, realm)
                    && self
                        .link_landings(index)
                        .into_iter()
                        .any(|made| last(made).is_some_and(|made| made.eq_ignore_ascii_case(name)))
            })
            .then(|| {
                realm
                    .is_host()
                    .then(|| self.entry_named(resource))
                    .flatten()
            })?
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

    /// What the host showed, before the call, at the name the filesystem
    /// change `change` made. Missing and unavailable stay distinct: an
    /// unavailable entry may exist, so a conditional change must retain the
    /// as-spelled alternative. A link is reported as present at its own name,
    /// not as the kind of its target.
    fn host_entry_state_in_realm(
        &self,
        change: &effinterp_proto::Effect,
        realm: &ExecutionRealm,
    ) -> HostEntry {
        if !realm.is_host() {
            return HostEntry::Unknown;
        }
        let path = match (change.attributes.get("spelled_path"), &change.resource) {
            (Some(effinterp_proto::AttrValue::String(spelled)), _) => spelled,
            (
                _,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                },
            ) => path,
            _ => return HostEntry::Unknown,
        };
        self.host_path_entry_state(path)
    }

    fn resource_entry_state_in_realm(
        &self,
        resource: &ResourceExpr,
        realm: &ExecutionRealm,
    ) -> HostEntry {
        if !realm.is_host() {
            return HostEntry::Unknown;
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = resource
        else {
            return HostEntry::Unknown;
        };
        self.host_path_entry_state(path)
    }

    fn host_path_entry_state(&self, path: &str) -> HostEntry {
        if !path.starts_with('/') || !self.is_host_realm() || self.budget.observations.is_none() {
            return HostEntry::Unknown;
        }
        match self.budget.observe_initial_path(path) {
            effinterp_proto::ObservationOutcome::Path(fact)
                if fact.kind == effinterp_proto::PathKind::Missing =>
            {
                HostEntry::Missing
            }
            effinterp_proto::ObservationOutcome::Path(fact) => HostEntry::Present(fact.kind),
            _ => HostEntry::Unknown,
        }
    }

    /// The nearest directory of `path`, among those ending no later than the
    /// separator at `deepest`, that this invocation created as a link, and
    /// `path` rejoined beneath the link's target, one path per alternative
    /// of the call ([`Self::created_link_readings`]); `None` for an
    /// alternative whose target the plan cannot name. An alternative where
    /// no link the call made stands at that directory reads on above it,
    /// and gives `path` itself where no link stands above either. `None`
    /// where no alternative meets a created link.
    fn created_link_above_in_realm(
        &self,
        path: &str,
        deepest: usize,
        end: usize,
        realm: &ExecutionRealm,
    ) -> Option<(Vec<Option<String>>, Vec<ProvenanceRef>)> {
        // The names this plan may have made links at, gathered once: every
        // directory of `path` is asked about, and most are none of them.
        let made = self.effects[..end]
            .iter()
            .enumerate()
            .filter(|(index, _)| self.may_make_link_in_realm(*index, realm))
            .flat_map(|(index, _)| self.link_landings(index))
            .filter_map(|made| match made {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => Some(path.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if made.is_empty() {
            return None;
        }
        self.created_link_above_among(&made, path, deepest, end, realm)
    }

    fn created_link_above_among(
        &self,
        made: &[&str],
        path: &str,
        deepest: usize,
        end: usize,
        realm: &ExecutionRealm,
    ) -> Option<(Vec<Option<String>>, Vec<ProvenanceRef>)> {
        for split in path.match_indices('/').map(|(index, _)| index).rev() {
            if split == 0 || split > deepest {
                continue;
            }
            let spelled = &path[..split];
            let name = spelled.rsplit('/').next();
            let exact = made.contains(&spelled);
            // A case-folding volume names an entry in any case.
            let casefold = !exact
                && made.iter().any(|made| {
                    made.rsplit('/')
                        .next()
                        .zip(name)
                        .is_some_and(|(made, name)| made.eq_ignore_ascii_case(name))
                });
            let parent = ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath {
                    path: spelled.to_string(),
                },
            };
            // A link is recorded by its entry, which a spelling through a
            // host link (`/tmp` for `/private/tmp`) reaches only by name.
            let found = self
                .created_link_readings_in_realm(&parent, end, realm.clone())
                .or_else(|| {
                    (realm.is_host() && casefold)
                        .then(|| self.entry_named(&parent))
                        .flatten()
                        .and_then(|entry| {
                            self.created_link_readings_in_realm(&entry, end, realm.clone())
                        })
                });
            let Some((readings, mut provenance)) = found else {
                continue;
            };
            let mut targets = Vec::new();
            for reading in readings {
                match reading {
                    NameReading::Link(Some(ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path: target },
                    })) => targets.push(Some(format!(
                        "{}/{}",
                        target.trim_end_matches('/'),
                        &path[split + 1..]
                    ))),
                    NameReading::Link(_) => targets.push(None),
                    NameReading::Unbounded => {
                        return Some((vec![None; CREATED_LINK_ALTERNATIVE_LIMIT + 1], provenance));
                    }
                    NameReading::AsSpelled => {
                        match self.created_link_above_among(made, path, split - 1, end, realm) {
                            Some((above, above_provenance)) => {
                                targets.extend(above);
                                provenance.extend(above_provenance);
                            }
                            None => targets.push(Some(path.to_string())),
                        }
                    }
                }
            }
            let mut distinct = Vec::new();
            for target in targets {
                if !distinct.contains(&target) {
                    distinct.push(target);
                }
            }
            return Some((distinct, provenance));
        }
        None
    }

    /// The sources a move's landing write at slot `index` took its entries
    /// from, and the slot of each move. A pairing the plan cannot read stays
    /// unbounded instead of making the landing disappear from name history.
    fn move_sources(&self, index: usize) -> Option<Vec<TransferSource>> {
        let landing = &self.effects[index];
        if landing.operation.as_str() != "filesystem.write" {
            return None;
        }
        let landing_execution = self
            .bind_mount_effect_source(index)
            .and_then(|source| self.effects.get(source))
            .map_or(landing.execution, |source| source.execution);
        let bindings = self
            .transfer_bindings
            .iter()
            .filter(|binding| binding.destination as usize == index)
            .filter(|binding| {
                self.effects
                    .get(binding.source as usize)
                    .is_some_and(|source| {
                        source.operation.as_str() == "filesystem.delete"
                            && source.execution == landing_execution
                    })
            })
            .collect::<Vec<_>>();
        if bindings.is_empty() {
            return None;
        }
        Some(
            bindings
                .into_iter()
                .map(|binding| {
                    let Some(source) = self.effects.get(binding.source as usize) else {
                        return TransferSource::Unbounded;
                    };
                    if source.operation.as_str() != "filesystem.delete"
                        || source.execution != landing_execution
                    {
                        return TransferSource::Unbounded;
                    }
                    let Some(moved) =
                        self.effects[..binding.source as usize]
                            .iter()
                            .rposition(|effect| {
                                effect.operation.as_str() == "filesystem.move"
                                    && effect.resource == source.resource
                                    && effect.execution == source.execution
                            })
                    else {
                        return TransferSource::Unbounded;
                    };
                    TransferSource::Known {
                        source: source.resource.clone(),
                        before: moved,
                        realm: source.realm.clone(),
                    }
                })
                .collect(),
        )
    }

    /// Whether the transfer at slot `index`, a move or link-preserving
    /// copy whose landing `name_change_in_realm` read, may carry a link
    /// entry: [`Self::may_make_link`] of its landing, whose answer is kept
    /// across name readings. Invocation-created links come from name
    /// history; otherwise the initial host entry must be a link or
    /// unavailable. A source the call certainly replaced or removed without
    /// leaving a link cannot make its landing part of link history.
    fn transfer_may_carry_link(&self, index: usize) -> bool {
        self.may_make_link_in_realm(index, &self.effects[index].realm)
    }

    fn transfer_sources_may_be_link_within(
        &self,
        sources: &[TransferSource],
        memo: &mut [Option<bool>],
    ) -> bool {
        sources
            .iter()
            .any(|source| self.transfer_source_may_be_link(source, memo))
    }

    fn transfer_source_may_be_link(
        &self,
        source: &TransferSource,
        memo: &mut [Option<bool>],
    ) -> bool {
        let TransferSource::Known {
            source,
            before,
            realm,
        } = source
        else {
            return true;
        };
        if self
            .created_link_readings_in_realm(source, *before, realm.clone())
            .is_some()
        {
            return true;
        }
        let latest_certain = self
            .latest_name_change_in_realm(source, *before, realm)
            .filter(|(_, certain, _)| *certain)
            .map(|(change, _, _)| change.index());
        if let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = source
            && self.effects[latest_certain.unwrap_or(0)..*before]
                .iter()
                .enumerate()
                .map(|(offset, effect)| (latest_certain.unwrap_or(0) + offset, effect))
                .filter(|(index, _)| self.may_make_link_within(*index, realm, memo))
                .flat_map(|(index, _)| self.link_landings(index))
                .any(|landing| {
                    matches!(landing,
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path: landing },
                        } if path_beneath(landing, path).is_some()
                            || path_beneath(path, landing).is_some())
                })
        {
            return true;
        }
        if latest_certain.is_some() {
            return false;
        }
        matches!(
            self.resource_entry_state_in_realm(source, realm),
            HostEntry::Present(effinterp_proto::PathKind::Symlink) | HostEntry::Unknown
        )
    }

    /// The source selections a link-preserving transfer copied to the write
    /// at `index`. The source effect is the contract: `follow_links: false`
    /// means the transfer carries the directory entry itself, independent of
    /// which command or model produced it. Every conservative transfer
    /// binding remains an alternative so an ambiguous source fails closed.
    fn link_copy_sources(&self, index: usize) -> Option<Vec<TransferSource>> {
        let landing = self.effects.get(index)?;
        if landing.operation.as_str() != "filesystem.write" {
            return None;
        }
        let bindings = self
            .transfer_bindings
            .iter()
            .filter(|binding| binding.destination as usize == index)
            .collect::<Vec<_>>();
        let preserves_a_link = bindings.iter().any(|binding| {
            self.effects
                .get(binding.source as usize)
                .is_some_and(|source| {
                    source.operation.as_str() == "filesystem.read"
                        && source.attributes.get("follow_links")
                            == Some(&effinterp_proto::AttrValue::Bool(false))
                })
        });
        preserves_a_link.then(|| {
            bindings
                .into_iter()
                .map(|binding| {
                    let Some(source) = self.effects.get(binding.source as usize) else {
                        return TransferSource::Unbounded;
                    };
                    if source.operation.as_str() != "filesystem.read"
                        || source.attributes.get("follow_links")
                            != Some(&effinterp_proto::AttrValue::Bool(false))
                    {
                        return TransferSource::Unbounded;
                    }
                    TransferSource::Known {
                        source: source.resource.clone(),
                        before: binding.source as usize,
                        realm: source.realm.clone(),
                    }
                })
                .collect()
        })
    }

    /// Whether the transfer whose landing write is at slot `index` put its
    /// source onto `destination` (`Some(true)`) or placed it inside that
    /// directory (`Some(false)`); `None` where the plan cannot tell. A model
    /// states when `--no-target-directory` forces the direct landing, or
    /// records placement into a directory. A placement that depends on an
    /// earlier conditional change leaves both outcomes. Otherwise the host's
    /// initial answer decides: a missing name or file takes the source entry;
    /// a directory, or a link to one, takes the entry inside.
    fn transfer_renames_onto(
        &self,
        destination: &str,
        index: usize,
        realm: &ExecutionRealm,
    ) -> Option<bool> {
        if self.effect_flag_attribute(index, "no_target_directory") {
            return Some(true);
        }
        if let Some(certain) = self.directory_placement_certain(index as u32) {
            return certain.then_some(false);
        }
        if self.budget.may_be_copied(destination) || self.budget.may_be_extracted(destination) {
            return None;
        }
        if !realm.is_host() {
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

    /// Whether the transfer execution that owns landing write `index` carries
    /// `--no-clobber` or `-n`, including a combined short-option word. The
    /// declarative model identifies the landing; argv retains option spelling
    /// without adding a public effect attribute solely for name resolution.
    fn transfer_has_no_clobber(&self, index: usize) -> bool {
        let Some(effect) = self.effects.get(index) else {
            return false;
        };
        let Some(effinterp_proto::Subject::Exec { argv, .. }) = self
            .execution_nodes
            .get(effect.execution.0 as usize)
            .map(|execution| &execution.subject)
        else {
            return false;
        };
        let mut options = true;
        for word in argv.iter().skip(1) {
            if word == "--" {
                options = false;
                continue;
            }
            if !options {
                continue;
            }
            if word == "--no-clobber" {
                return true;
            }
            if !word.starts_with("--")
                && word
                    .strip_prefix('-')
                    .is_some_and(|flags| flags.contains('n'))
            {
                return true;
            }
        }
        false
    }

    /// Rewrite a host path, or the literal directory of a glob, that lies
    /// beneath a link this invocation created to the same path through the
    /// link's target. Pathname resolution follows a link in every ancestor
    /// position, whatever the operation, and the host's initial snapshot
    /// predates the link, so the plan's own creation evidence is the only
    /// way to the entry the operation meets. The final component of a path
    /// is left as it is: a delete or move names the link itself, and a read
    /// or write that accesses its referent follows it on its own
    /// ([`Self::follow_created_content_identity`]).
    ///
    /// `None` when no created link lies above the path. A created link whose
    /// target the plan cannot name, or a chain past
    /// [`CREATED_LINK_HOP_LIMIT`], leaves the resource as spelled and returns
    /// [`CreatedLinkReach::TargetUnknown`], for the caller to state the
    /// gap.
    pub(crate) fn follow_created_parent_links(
        &self,
        resource: &mut ResourceExpr,
    ) -> Option<CreatedLinkReach> {
        self.follow_created_links(resource, false)
    }

    /// Read links above a filesystem selection and, for an open, at its final
    /// component. All targets of the selection are kept until the bound.
    pub(crate) fn follow_created_links(
        &self,
        resource: &mut ResourceExpr,
        follow_final: bool,
    ) -> Option<CreatedLinkReach> {
        self.follow_created_links_before(resource, self.effects.len(), follow_final)
    }

    fn follow_created_links_before(
        &self,
        resource: &mut ResourceExpr,
        end: usize,
        follow_final: bool,
    ) -> Option<CreatedLinkReach> {
        self.follow_created_links_before_in_realm(
            resource,
            end,
            follow_final,
            &self.current_realm(),
        )
    }

    fn follow_created_links_before_in_realm(
        &self,
        resource: &mut ResourceExpr,
        end: usize,
        follow_final: bool,
        realm: &ExecutionRealm,
    ) -> Option<CreatedLinkReach> {
        if !self.effects_may_make_link(end) {
            return None;
        }
        let mut nodes = Vec::new();
        // Each alternative's resource so far, and the resources its walk
        // has met; an alternative is done once no created link lies above.
        let mut walks = match resource {
            ResourceExpr::Union { alternatives } if follow_final => alternatives
                .iter()
                .map(|member| (member.clone(), vec![member.clone()]))
                .collect(),
            _ => vec![(resource.clone(), vec![resource.clone()])],
        };
        let mut reached: Vec<ResourceExpr> = Vec::new();
        let mut next = 0;
        let mut target_unavailable = false;
        let mut hop_limit = false;
        while let Some((current, seen)) = walks.get(next).cloned() {
            next += 1;
            let Some((path, deepest)) = created_link_walk_path(&current) else {
                push_distinct(&mut reached, current);
                continue;
            };
            let opens_entry = follow_final && matches!(current, ResourceExpr::Concrete { .. });
            let targets = if opens_entry {
                self.final_created_link_targets_in_realm(&current, &path, deepest, end, realm)
            } else {
                self.created_link_above_in_realm(&path, deepest, end, realm)
            };
            let Some((targets, provenance)) = targets else {
                push_distinct(&mut reached, current);
                continue;
            };
            if targets.len() > CREATED_LINK_ALTERNATIVE_LIMIT {
                nodes.extend(provenance);
                *resource = crate::value::unresolved_resource("filesystem");
                return Some(CreatedLinkReach::Unbounded(nodes));
            }
            let unknown = targets.iter().any(Option::is_none);
            target_unavailable |= unknown;
            let mut followed = unknown;
            for target in targets.into_iter().flatten() {
                // An alternative with no created link above keeps the path,
                // and a descriptor or `/proc/self` path resolves in the
                // process that opens it, so the descriptor model reads it
                // by the spelling.
                if target == path || !opens_entry && crate::process_paths::is_per_process(&target) {
                    push_distinct(&mut reached, current.clone());
                    continue;
                }
                followed = true;
                if seen.len() > CREATED_LINK_HOP_LIMIT {
                    hop_limit = true;
                    continue;
                }
                let target = with_walk_path(&current, target);
                if seen.contains(&target) {
                    push_distinct(&mut reached, target);
                    continue;
                }
                let mut seen = seen.clone();
                seen.push(target.clone());
                if !walks[next..]
                    .iter()
                    .any(|(pending, visited)| pending == &target && visited == &seen)
                {
                    walks.push((target, seen));
                }
            }
            if followed {
                nodes.extend(provenance);
            }
            if walks.len() - next + reached.len() > CREATED_LINK_ALTERNATIVE_LIMIT {
                *resource = crate::value::unresolved_resource("filesystem");
                return Some(CreatedLinkReach::Unbounded(nodes));
            }
        }
        if (target_unavailable || hop_limit && !follow_final) && reached.is_empty() {
            return Some(CreatedLinkReach::TargetUnknown(nodes));
        }
        if hop_limit && reached.is_empty() {
            *resource = crate::value::unresolved_resource("filesystem");
            return Some(CreatedLinkReach::Followed {
                provenance: nodes,
                incomplete: false,
            });
        }
        if nodes.is_empty() {
            return None;
        }
        *resource = match <[ResourceExpr; 1]>::try_from(reached) {
            Ok([alternative]) => alternative,
            Err(alternatives) => effinterp_proto::normalize_resource(
                ResourceExpr::Union { alternatives },
                self.path_platform,
            ),
        };
        Some(CreatedLinkReach::Followed {
            provenance: nodes,
            incomplete: target_unavailable || hop_limit,
        })
    }

    /// The final entry's readings, including the parent walk in alternatives
    /// where the entry itself is no link made by this invocation.
    fn final_created_link_targets_in_realm(
        &self,
        resource: &ResourceExpr,
        path: &str,
        deepest: usize,
        end: usize,
        realm: &ExecutionRealm,
    ) -> Option<(Vec<Option<String>>, Vec<ProvenanceRef>)> {
        let final_link = self
            .created_link_readings_in_realm(resource, end, realm.clone())
            .or_else(|| {
                self.created_link_readings_in_realm(
                    &self.entry_named_if_changed_in_realm(resource, end, realm)?,
                    end,
                    realm.clone(),
                )
            });
        let Some((readings, mut provenance)) = final_link else {
            return self.created_link_above_in_realm(path, deepest, end, realm);
        };
        let mut targets = Vec::new();
        for reading in readings {
            match reading {
                NameReading::Link(Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                })) => targets.push(Some(path)),
                NameReading::Link(_) => targets.push(None),
                NameReading::Unbounded => {
                    return Some((vec![None; CREATED_LINK_ALTERNATIVE_LIMIT + 1], provenance));
                }
                NameReading::AsSpelled => {
                    if let Some((above, nodes)) =
                        self.created_link_above_in_realm(path, deepest, end, realm)
                    {
                        targets.extend(above);
                        provenance.extend(nodes);
                    } else {
                        targets.push(Some(path.to_string()));
                    }
                }
            }
        }
        Some((targets, provenance))
    }

    /// Whether the effect at `index` is on `resource` as a command spelled
    /// it: the effect carries the name of the path's entry
    /// ([`Self::entry_named_path`]), which differs from the spelling beneath
    /// a linked directory or through a per-process alias.
    pub(crate) fn effect_is_on(&self, index: usize, resource: &ResourceExpr) -> bool {
        let Some(recorded) = self.effect_resource(index) else {
            return false;
        };
        if recorded == resource || self.entry_named(resource).as_ref() == Some(recorded) {
            return true;
        }
        // A path spelled through a per-process alias (`/proc/self/root/etc`)
        // is recorded as the path its effect's process reaches.
        let effect = &self.effects[index];
        if !effect.realm.is_host() {
            return false;
        }
        self.read_process_aliases_in(resource.clone(), effect.execution)
            .into_iter()
            .map(|read| effinterp_proto::normalize_resource(read, self.path_platform))
            .any(|read| {
                read != *resource
                    && (read == *recorded || self.entry_named(&read).as_ref() == Some(recorded))
            })
    }
}

fn push_distinct(resources: &mut Vec<ResourceExpr>, resource: ResourceExpr) {
    if !resources.contains(&resource) {
        resources.push(resource);
    }
}

fn path_beneath<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if path == root {
        return Some("");
    }
    let root = root.trim_end_matches('/');
    path.strip_prefix(root)?.strip_prefix('/')
}

fn join_path(root: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        root.to_string()
    } else {
        format!("{}/{suffix}", root.trim_end_matches('/'))
    }
}

/// A link this invocation surely made at a host path
/// ([`PlanBuilder::surely_created_link`]).
pub(crate) struct CreatedLink {
    /// The path the link leads to, as a danger check reads it
    /// (`models::common::link_target_resource`): its `..` resolved through
    /// the host's links, or collapsed lexically where the host gave no
    /// answer.
    pub(crate) target: String,
    /// The slot of the effect that made the link.
    pub(crate) slot: usize,
    /// What the link names spelled from the root before its `..`
    /// components collapse, where Nah knows its stored text.
    pub(crate) spelling: Option<String>,
}

/// What a name holds, in one alternative of the call, when a use meets it,
/// as the links the call made leave it ([`PlanBuilder::created_link_readings`]).
#[derive(Clone, Debug, PartialEq)]
enum NameReading {
    /// A link the call made, leading to the resource; `None` where the
    /// plan cannot name where.
    Link(Option<ResourceExpr>),
    /// The name has more alternatives than the plan may enumerate.
    Unbounded,
    /// No link the call made: the name holds what the host showed or what
    /// a change that made no link left, and reads as spelled.
    AsSpelled,
}

/// One change that decides what a name holds while created links are
/// resolved ([`PlanBuilder::latest_name_change`]).
enum NameChange {
    /// A creation, removal or write at the name itself.
    Direct { index: usize },
    /// A move or link-preserving copy carried one or more possible source
    /// entries to the name.
    Transferred {
        index: usize,
        sources: Vec<TransferredName>,
        landing_certain: bool,
    },
}

impl NameChange {
    fn index(&self) -> usize {
        match self {
            Self::Direct { index } | Self::Transferred { index, .. } => *index,
        }
    }
}

/// A source entry a move or link-preserving copy may carry to the name being
/// resolved.
#[derive(PartialEq)]
enum TransferredName {
    Known {
        source: ResourceExpr,
        /// Read the source's name state before this effect slot.
        before: usize,
        realm: ExecutionRealm,
    },
    /// The transfer's source or landing cannot be enumerated.
    Unbounded,
}

/// A source endpoint paired to a move or link-preserving copy's landing write.
enum TransferSource {
    Known {
        source: ResourceExpr,
        before: usize,
        realm: ExecutionRealm,
    },
    Unbounded,
}

fn add_transferred_name(sources: &mut Vec<TransferredName>, source: TransferredName) {
    if !sources.contains(&source) {
        sources.push(source);
    }
}

/// The concrete filesystem members of `resource`; `None` when any member
/// cannot be enumerated.
fn concrete_fs_paths(resource: &ResourceExpr) -> Option<Vec<String>> {
    let mut paths = Vec::new();
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => paths.push(path.clone()),
        ResourceExpr::Union { alternatives } => {
            for alternative in alternatives {
                for path in concrete_fs_paths(alternative)? {
                    if !paths.contains(&path) {
                        paths.push(path);
                    }
                }
            }
        }
        _ => return None,
    }
    Some(paths)
}

/// Whether a transfer landing on `destination`, a selection whose paths the
/// plan cannot list, may leave an entry at `path`: one landing is `path` or
/// a folder above it, which takes the entry inside or holds it beneath a
/// moved folder. A landing such as `mv p* p` puts (`p/p*`), or a copy into
/// `$(mktemp -d)`, therefore never decides what a PATH candidate holds.
///
/// Names compare as any volume may read them ([`case_blind_glob`]): on a
/// case-insensitive volume `Fixture-Moved` is the folder `mv` filled as
/// `fixture-moved`. A landing that ends in a source's own last name may be
/// the entry placed inside the destination (`mv t* h` records `h/t*`), and
/// the same move renames a lone source onto the destination itself (`h`),
/// so its folder counts as a landing too. `true` wherever the spelling is
/// not known well enough to rule `path` out.
fn landing_may_hold_path(
    destination: &ResourceExpr,
    sources: &[TransferSource],
    path: &str,
) -> bool {
    if let ResourceExpr::Union { alternatives } = destination {
        return alternatives
            .iter()
            .any(|landing| landing_may_hold_path(landing, sources, path));
    }
    let Some(spelling) = SpelledLanding::of(destination) else {
        return true;
    };
    let landing_name = spelling.last_name();
    let placed_inside = sources.iter().any(|source| match source {
        TransferSource::Known { source, .. } => SpelledLanding::of(source)
            .as_ref()
            .and_then(SpelledLanding::last_name)
            .zip(landing_name)
            .is_none_or(|(source, landing)| names_may_be_one(source, landing)),
        TransferSource::Unbounded => true,
    }) || landing_name.is_none();
    let glob = if placed_inside {
        spelling.parent_glob()
    } else {
        spelling.glob()
    };
    let (Some(glob), Some(spelled)) = (
        case_blind_glob(&glob),
        case_blind_glob(&crate::paths::escape_fs_glob_path(path)),
    ) else {
        return true;
    };
    effinterp_proto::globs_may_overlap(&glob, &spelled)
        || effinterp_proto::globs_may_overlap(&format!("{glob}/*"), &spelled)
}

/// Whether two spelled names may name one entry on some volume: equal but
/// for ASCII case, or spelled with characters [`case_blind_glob`] cannot
/// tell apart.
fn names_may_be_one(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right) || !left.is_ascii() || !right.is_ascii()
}

/// `glob` as every volume may compare it: ASCII letters in lower case, as a
/// case-insensitive volume (macOS's default, Windows) folds them, and each
/// other character a `*`, since such a volume may also fold its case or its
/// Unicode form (composed and decomposed accents differ in length). `None`
/// for a bracket expression holding such a character, which no single
/// position can stand for.
fn case_blind_glob(glob: &str) -> Option<String> {
    if glob.contains('[') && !glob.is_ascii() {
        return None;
    }
    let mut folded = String::with_capacity(glob.len());
    let mut chars = glob.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek().is_some_and(|next| !next.is_ascii()) {
            continue;
        }
        if c.is_ascii() {
            folded.push(c.to_ascii_lowercase());
        } else {
            folded.push('*');
        }
    }
    Some(folded)
}

/// A filesystem selection spelled as a glob or a join, read for
/// [`landing_may_hold_path`]: each spelled part keeps its text in order,
/// without the separators a join may add or merge at its ends, and every
/// other part, as `$TMPDIR` or an unread value, is unknown text.
struct SpelledLanding {
    /// Spelled text of a part, or `None` for an unknown one.
    parts: Vec<Option<String>>,
}

impl SpelledLanding {
    /// `None` where a part names `.` or `..`, which make the folders on the
    /// way differ from the spelling, or where `resource` is neither a glob
    /// nor a join.
    fn of(resource: &ResourceExpr) -> Option<Self> {
        let parts = match resource {
            ResourceExpr::Join { parts } => parts.as_slice(),
            ResourceExpr::Pattern { .. } | ResourceExpr::Concrete { .. } => {
                std::slice::from_ref(resource)
            }
            _ => return None,
        };
        let mut spelled = Vec::new();
        for part in parts {
            let text = match part {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => crate::paths::escape_fs_glob_path(path),
                ResourceExpr::Literal { value } => crate::paths::escape_fs_glob_path(value),
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
                } => glob.clone(),
                _ => {
                    spelled.push(None);
                    continue;
                }
            };
            if text.split('/').any(|segment| matches!(segment, "." | "..")) {
                return None;
            }
            let text = text.trim_matches('/');
            if !text.is_empty() {
                spelled.push(Some(text.to_string()));
            }
        }
        Some(Self { parts: spelled })
    }

    /// The last name the spelling ends in; `None` where unknown text ends it.
    fn last_name(&self) -> Option<&str> {
        let last = self.parts.last()?.as_deref()?;
        last.rsplit('/').next()
    }

    /// A glob every path the spelling may name matches, as
    /// [`effinterp_proto::globs_may_overlap`] reads globs: a `*` there
    /// crosses folders, so it stands for unknown text and for the separator
    /// a join may put between two spelled parts.
    fn glob(&self) -> String {
        let mut glob = String::from("*");
        let mut after_spelled = false;
        for part in &self.parts {
            match part {
                Some(text) => {
                    if after_spelled {
                        glob.push('*');
                    }
                    glob.push_str(text);
                    after_spelled = true;
                }
                None => {
                    glob.push('*');
                    after_spelled = false;
                }
            }
        }
        glob
    }

    /// [`Self::glob`] of the folder that holds the named entry: the last
    /// name dropped, or every path where no spelled folder remains.
    fn parent_glob(&self) -> String {
        let glob = self.glob();
        match glob.rfind('/') {
            Some(slash) => glob[..slash].to_string(),
            None => String::from("*"),
        }
    }
}

/// Add `reading` to `readings` unless one alternative already reads so.
fn add_name_reading(readings: &mut Vec<NameReading>, reading: NameReading) {
    if !readings.contains(&reading) {
        readings.push(reading);
    }
}

fn name_readings_unbounded(readings: &[NameReading]) -> bool {
    readings.contains(&NameReading::Unbounded) || readings.len() > CREATED_LINK_ALTERNATIVE_LIMIT
}

/// The resource every alternative's link names, where each reads as one
/// link to one target the plan names; `None` otherwise.
fn agreed_link_target(readings: &[NameReading]) -> Option<ResourceExpr> {
    match readings {
        [NameReading::Link(target)] => target.clone(),
        _ => None,
    }
}

/// The path or glob text `resource` spells, from the root, and the
/// separator its created links are looked for at or above: a glob's
/// matches lie beneath the directory its literal text spells, so a link
/// there is followed too. `None` for anything else.
fn created_link_walk_path(resource: &ResourceExpr) -> Option<(String, usize)> {
    let (path, deepest) = match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => (path, path.trim_end_matches('/').rfind('/')),
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
        } => (
            glob,
            glob.find(['*', '?', '[', '{', '\\'])
                .and_then(|pattern| glob[..pattern].rfind('/')),
        ),
        _ => return None,
    };
    (path.starts_with('/')).then_some(())?;
    Some((path.clone(), deepest?))
}

/// `resource`, a path or glob as [`created_link_walk_path`] reads it, with
/// its text replaced by `path`.
fn with_walk_path(resource: &ResourceExpr, path: String) -> ResourceExpr {
    let mut resource = resource.clone();
    match &mut resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: text },
        }
        | ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob: text, .. },
        } => *text = path,
        _ => {}
    }
    resource
}

/// Whether the directory creations a call recorded leave a directory for
/// the command being modeled ([`PlanBuilder::directory_creation_before_current_use`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectoryCreation {
    /// One has run whenever the command runs.
    Surely,
    /// One may have run before it, or not.
    Maybe,
    /// None runs before it.
    None,
}

/// Where a link creation put its link, for one name
/// ([`PlanBuilder::link_landing`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkLanding {
    /// At that name, in every alternative where it ran.
    Surely,
    /// At that name in some alternatives, elsewhere in others.
    Maybe,
}

/// The initial host entry at a name a change uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostEntry {
    Missing,
    Present(effinterp_proto::PathKind),
    Unknown,
}

/// The readings of one name at each effect slot, with one destination for
/// rebasing the target spelling when the link itself was moved or copied.
#[derive(Default)]
struct ReadingMemo<'a> {
    realm: ExecutionRealm,
    transferred_to: Option<&'a ResourceExpr>,
    /// The end of the whole name reading, used to prove that exhaustive
    /// branch changes leave no as-spelled alternative.
    root_end: usize,
    answers: std::collections::HashMap<usize, Option<NameReadings>>,
}

type NameReadings = (Vec<NameReading>, Vec<ProvenanceRef>);

/// Name readings shared within one outermost created-link query. Reading a
/// name asks, for each earlier move or link-preserving copy, what stood at
/// its sources, and each of those asks the same of the transfers before it,
/// so without sharing a chain of transfers repeats every earlier question
/// once per later transfer: exponential in moves and copies. The
/// answers depend on the builder's effects and current condition, which
/// cannot change while a query borrows it, so the cache empties when the
/// outermost [`NameHistoryScope`] closes.
#[derive(Default)]
pub(crate) struct NameHistoryCache {
    /// Open scopes; the answers are cleared when it returns to zero.
    depth: usize,
    readings: Vec<SharedReading>,
}

impl NameHistoryCache {
    fn readings(
        &self,
        resource: &ResourceExpr,
        end: usize,
        realm: &ExecutionRealm,
        transferred_to: Option<&ResourceExpr>,
    ) -> Option<&Option<NameReadings>> {
        self.readings
            .iter()
            .find(|shared| {
                shared.end == end
                    && &shared.resource == resource
                    && &shared.realm == realm
                    && shared.transferred_to.as_ref() == transferred_to
            })
            .map(|shared| &shared.answer)
    }
}

/// One fresh name reading ([`PlanBuilder::shared_link_readings`]) and its
/// answer.
struct SharedReading {
    resource: ResourceExpr,
    end: usize,
    realm: ExecutionRealm,
    transferred_to: Option<ResourceExpr>,
    answer: Option<NameReadings>,
}

/// An open name-history query ([`PlanBuilder::name_history_scope`]).
struct NameHistoryScope<'a> {
    cache: &'a std::cell::RefCell<NameHistoryCache>,
}

impl Drop for NameHistoryScope<'_> {
    fn drop(&mut self) {
        let mut cache = self.cache.borrow_mut();
        cache.depth -= 1;
        if cache.depth == 0 {
            cache.readings.clear();
        }
    }
}
