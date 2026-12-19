use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Condition, CoverageLevel,
    Domain, Effect, ExecutionNodeRef, ProvenanceKind, ProvenanceRef, ResourceExpr,
    ResourceIdentity, ValidationError,
};

use super::{
    CreatedLinkReach, KNOWN_DOMAINS, MAX_RESOURCE_DEPTH, PlanBuilder, bound_resource_depth,
};
use crate::limits::{NODE_BYTES, effect_id_scratch_bytes, retained_bytes, transfer_binding_bytes};
use crate::resource_transfer::TransferBinding;
use crate::value::unresolved_resource;
use crate::word::Word;

impl PlanBuilder {
    /// Record each path an operand can name. As for a symbolic filesystem
    /// effect split by `effect`, return the last recorded slot.
    pub(crate) fn path_operand_effect(&mut self, effect: Effect, operand: &Word) -> Option<u32> {
        if let [crate::word::WordPart::Glob(pattern)] = operand.parts.as_slice()
            && effect.resource.is_bound_shell_path()
            && let ResourceExpr::Property { base, .. } = &effect.resource
            && let ResourceExpr::Join { parts } = base.as_ref()
        {
            // Keep the glob for path observation. The bound occurrence
            // below identifies the one selected entry for content flow.
            let mut selection = effect.clone();
            selection.resource =
                crate::paths::filesystem_glob(pattern, parts.first().cloned(), self.path_platform);
            self.effect_with_saturation_domains(selection, &KNOWN_DOMAINS, Some(operand));
        }
        self.effect_with_saturation_domains(effect, &KNOWN_DOMAINS, Some(operand))
    }

    /// Add an effect whose overflow is known to be confined to one domain.
    pub(crate) fn effect_in_domain(&mut self, effect: Effect, domain: &'static str) -> Option<u32> {
        self.effect_with_saturation_domains(effect, &[domain], None)
    }

    /// Record that the effect in slot `source` is the source side of one
    /// modeled transfer whose destination side is slot `destination`. Both
    /// slots must already hold an effect; a refused endpoint contributes no
    /// pairing, which is why the emitters pass through
    /// [`crate::TransferBinding`] rather than positions they assumed.
    pub(crate) fn transfer_binding(&mut self, binding: TransferBinding) {
        let slots = self.effects.len() as u32;
        if binding.source >= slots || binding.destination >= slots {
            return;
        }
        if binding.source == binding.destination {
            return;
        }
        if self.transfer_bindings.contains(&binding) {
            return;
        }
        // One binding becomes at most one causal edge, so the graph's own
        // edge bound also bounds how many pairings are retained.
        if self.transfer_bindings.len() as u64 >= self.limits.max_causal_edges {
            self.note_causality_saturated("max_causal_edges");
            return;
        }
        if !self.budget.try_charge_bytes(transfer_binding_bytes()) {
            self.note_saturated_at("max_analysis_bytes", None);
            return;
        }
        self.link_making_effects.borrow_mut().clear();
        self.link_free_effects.set(0);
        self.transfer_bindings.push(binding);
        self.note_move_destination(binding);
    }

    /// A rename puts its source's entry where it lands, whatever the host
    /// showed there, so a later `cd` into a moved directory enters what the
    /// source was ([`crate::models::common::directory_entry`]).
    /// The transfer of a rename runs from the source's delete, which the
    /// same execution states beside a `filesystem.move` of that source. It
    /// lands at the write's path, or at each entry a placement into a
    /// directory names.
    fn note_move_destination(&mut self, binding: TransferBinding) {
        let source = &self.effects[binding.source as usize];
        let write = &self.effects[binding.destination as usize];
        let renames = source.operation.as_str() == "filesystem.delete"
            && self.effects.iter().any(|moved| {
                moved.operation.as_str() == "filesystem.move"
                    && moved.execution == source.execution
                    && moved.resource == source.resource
            });
        let (
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: source },
            },
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: written },
            },
        ) = (&source.resource, &write.resource)
        else {
            return;
        };
        if !renames || !write.realm.is_host() {
            return;
        }
        let mut spellings = vec![written.clone()];
        if let Some(AttrValue::String(spelled)) = write.attributes.get("spelled_path") {
            spellings.push(spelled.clone());
        }
        let landed: Vec<String> = if let Some(entries) = self.placed_entries(binding.destination) {
            // A placed entry is named as the directory's entry resolves; a
            // use spelled through the written directory names it too.
            entries
                .iter()
                .filter_map(|entry| match entry {
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } => Some(path),
                    _ => None,
                })
                .flat_map(|entry| {
                    let name = entry.rsplit('/').next().unwrap_or(entry);
                    std::iter::once(entry.clone()).chain(
                        spellings
                            .iter()
                            .map(move |path| format!("{}/{name}", path.trim_end_matches('/'))),
                    )
                })
                .collect()
        } else {
            spellings
        };
        for path in landed {
            self.budget.note_moved_entry(&path, source);
        }
    }

    /// Record every pairing of one operation's source and destination slots.
    pub(crate) fn transfer_bindings(&mut self, bindings: &[TransferBinding]) {
        for binding in bindings {
            self.transfer_binding(*binding);
        }
    }

    pub(crate) fn recorded_transfers(&self) -> &[TransferBinding] {
        &self.transfer_bindings
    }

    /// Normalize and charge an effect before assigning its slot or recording
    /// its source write. A filesystem path is first read through the
    /// opening process's per-process aliases (`/proc/self/root/etc` is
    /// `/etc`), once, before any split below.
    pub(super) fn effect_with_saturation_domains(
        &mut self,
        mut effect: Effect,
        domains: &[&str],
        path_operand: Option<&Word>,
    ) -> Option<u32> {
        if effect.operation.domain() != "filesystem" {
            return self.record_effect_in_domains(effect, domains, path_operand);
        }
        let mut readings = self.read_effect_process_aliases(effect.resource.clone());
        if readings.len() == 1 {
            effect.resource = readings.pop().expect("one reading");
            return self.record_effect_in_domains(effect, domains, path_operand);
        }
        // Which reading holds depends on what the path's process is, which
        // the plan cannot know: each is one arm of a dispatch, as a branch
        // would hold it, so a danger reads every arm and an excuse none.
        let spelled = effinterp_proto::display_resource(&effect.resource);
        let span = effinterp_proto::ByteSpan {
            start: 0,
            end: spelled.len() as u32,
        };
        let arms = readings.len() as u32;
        let first = self.effects.len() as u32;
        let mut last = None;
        for (arm, resource) in readings.into_iter().enumerate() {
            let condition = self.source_condition(
                &spelled,
                span,
                effinterp_proto::ConditionKind::Dispatch,
                arm as u32,
                arms,
                true,
                false,
            );
            self.push_condition(condition);
            let mut one = effect.clone();
            one.resource = resource;
            if let Some(slot) = self.record_effect_in_domains(one, domains, path_operand) {
                last = Some(slot);
            }
            self.pop_condition();
        }
        let end = self.effects.len() as u32;
        if end - first > 1 {
            self.alias_reading_slots.push(first..end);
        }
        last
    }

    /// The other slots recorded for the same effect as `slot`, each one per-process
    /// alias reading of its path ([`Self::effect_with_saturation_domains`]).
    pub(crate) fn alias_reading_siblings(&self, slot: u32) -> Vec<u32> {
        self.alias_reading_slots
            .iter()
            .find(|slots| slots.contains(&slot))
            .map(|slots| slots.clone().filter(|sibling| *sibling != slot).collect())
            .unwrap_or_default()
    }

    fn record_effect_in_domains(
        &mut self,
        mut effect: Effect,
        domains: &[&str],
        path_operand: Option<&Word>,
    ) -> Option<u32> {
        if effect.operation.domain() == "filesystem"
            && let ResourceExpr::Join { parts } = &effect.resource
            && let Some((index, alternatives)) =
                parts.iter().enumerate().find_map(|(index, part)| {
                    if let ResourceExpr::Union { alternatives } = part {
                        alternatives
                            .iter()
                            .any(|alternative| {
                                matches!(
                                    alternative,
                                    ResourceExpr::Literal { .. }
                                        | ResourceExpr::Concrete {
                                            identity: ResourceIdentity::FsPath { .. }
                                        }
                                )
                            })
                            .then_some((index, alternatives))
                    } else {
                        None
                    }
                })
        {
            // A path prefix with several possible values names a complete
            // path for each value, including any known protected member.
            let mut last = None;
            for alternative in alternatives.clone() {
                let mut parts = parts.clone();
                parts[index] = alternative;
                let mut one = effect.clone();
                one.resource = effinterp_proto::normalize_resource(
                    ResourceExpr::Join { parts },
                    self.path_platform,
                );
                if let Some(slot) = self.record_effect_in_domains(one, domains, path_operand) {
                    last = Some(slot);
                }
                if self.budget.exhausted() {
                    break;
                }
            }
            return last;
        }
        if effect.operation.spec().is_some()
            && effect.operation.domain() == "filesystem"
            && matches!(effect.resource, ResourceExpr::Union { .. })
        {
            // The bridge labels paths individually. A union of distinct
            // operand spellings retains each path as a separate effect.
            let parts = if let Some(operand) = path_operand {
                crate::paths::separate_word_path_union(
                    effect.resource.clone(),
                    operand,
                    effect.operation.as_str() == "filesystem.delete",
                )
            } else {
                crate::paths::separate_unresolved_path_union(effect.resource.clone())
            };
            if parts.len() > 1 {
                let mut last = None;
                for resource in parts {
                    let mut one = effect.clone();
                    one.resource = resource;
                    if let Some(slot) = self.record_effect_in_domains(one, domains, path_operand) {
                        last = Some(slot);
                    }
                }
                return last;
            }
        }
        if effect.operation.spec().is_none() {
            self.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::UNTYPED_RESOURCE,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    domains: vec![Domain::new(effect.operation.domain())],
                    affected_resource: Some(unresolved_resource(effect.operation.domain())),
                    callee: None,
                    provenance: effect.provenance,
                    limit: None,
                    detail: Some(format!(
                        "unregistered_operation: {}",
                        effect.operation.as_str()
                    )),
                },
                CoverageLevel::Partial,
            );
            return None;
        }
        // The effect's own source span explains where the budget ran out.
        let span = self.first_source_span(&effect.provenance);
        if !self.budget.try_charge_steps(1) {
            self.note_saturated_at("max_analysis_steps", span);
            return None;
        }
        if (self.effects.len() as u64) >= self.limits.max_effects {
            self.note_saturated_domains("max_effects", domains);
            return None;
        }
        let depth_limited = bound_resource_depth(
            &mut effect.resource,
            MAX_RESOURCE_DEPTH,
            effect.operation.domain(),
        );
        if depth_limited {
            effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
        }
        if depth_limited && effect.operation.domain() == "artifact" {
            self.boundary(Boundary {
                reason: BoundaryReason::MODEL_COVERAGE,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                domains: vec![Domain::new("artifact")],
                affected_resource: Some(effect.resource.clone()),
                callee: None,
                provenance: effect.provenance.clone(),
                limit: None,
                detail: Some("artifact field exceeds the bounded resource depth".into()),
            });
        }
        if let ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
        } = &mut effect.resource
            && let Some(collapsed) =
                effinterp_proto::collapse_wildcard_parents(glob, self.path_platform)
        {
            let original = std::mem::replace(glob, collapsed);
            self.boundary(Boundary {
                reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                domains: vec![Domain::new(effect.operation.domain())],
                affected_resource: Some(effect.resource.clone()),
                callee: None,
                provenance: effect.provenance.clone(),
                limit: None,
                detail: Some(format!(
                    "{original}: a parent after a wildcard is read as the wildcard's directory; a match that is a symlink resolves it at its target's parent"
                )),
            });
        }
        effect.resource = effinterp_proto::normalize_resource(effect.resource, self.path_platform);
        // A path beneath a link this invocation created reaches the entry
        // through the link's target, whatever the operation, before any later
        // step keys the effect by its resource.
        if effect.operation.domain() == "filesystem" {
            let lexical = effect.resource.clone();
            let follow_final =
                effect.attributes.get("follow_final_link") == Some(&AttrValue::Bool(true));
            match self.follow_created_links(&mut effect.resource, follow_final) {
                None => {}
                Some(
                    reach @ (CreatedLinkReach::Followed { .. } | CreatedLinkReach::Unbounded(_)),
                ) => {
                    effect
                        .provenance
                        .extend(self.created_link_provenance(reach));
                }
                Some(CreatedLinkReach::TargetUnknown(nodes)) => {
                    self.boundary_with_coverage(
                        Boundary {
                            reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
                            class: BoundaryClass::Unresolved,
                            scope: BoundaryScope::Invocation,
                            domains: vec![Domain::new("filesystem")],
                            affected_resource: Some(lexical),
                            callee: None,
                            provenance: nodes.clone(),
                            limit: None,
                            detail: Some("created link target unresolved".to_string()),
                        },
                        CoverageLevel::Partial,
                    );
                    effect.provenance.extend(nodes);
                    effect.resource = unresolved_resource("filesystem");
                }
            }
        }
        let mut alias_resource = None;
        // An mv landing replaces its final entry; it follows created links
        // only in parent components. Every other modeled content write opens
        // its final component and therefore follows a link there.
        let move_destination = effect.operation.as_str() == "filesystem.write"
            && effect.provenance.iter().any(|reference| {
                self.provenance
                    .get(reference.0 as usize)
                    .is_some_and(|node| {
                        matches!(&node.kind, ProvenanceKind::ModelApplication { model }
                        if model.starts_with("coreutils/mv@v1#"))
                    })
            });
        if effect.operation.as_str() == "filesystem.write" && !move_destination {
            let lexical = effect.resource.clone();
            if let Some(
                reach @ (CreatedLinkReach::Followed { .. } | CreatedLinkReach::Unbounded(_)),
            ) = self.follow_created_links(&mut effect.resource, true)
            {
                alias_resource = Some(lexical);
                effect
                    .provenance
                    .extend(self.created_link_provenance(reach));
            }
        }
        // `execve` follows the final component too, and a hard link is the
        // same inode, so the program a created name runs is the program its
        // target holds. The spelled name stays in argv and in the execution
        // input; only the executable's identity is the target's.
        if matches!(
            effect.operation.as_str(),
            "process.exec" | "process.code_execution"
        ) && let ResourceExpr::Concrete {
            identity:
                identity @ ResourceIdentity::Process {
                    path: Some(path), ..
                },
        } = &effect.resource
            && let Some((target, provenance)) = self.launched_alias_path(path)
        {
            let process = |target| {
                let mut identity = identity.clone();
                if let ResourceIdentity::Process { path, .. } = &mut identity {
                    *path = match target {
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        } => Some(path),
                        _ => None,
                    };
                }
                ResourceExpr::Concrete { identity }
            };
            effect.resource = match target {
                ResourceExpr::Union { alternatives } => ResourceExpr::Union {
                    alternatives: alternatives.into_iter().map(process).collect(),
                },
                target => process(target),
            };
            effect.provenance.extend(provenance);
        }
        // `realpath` prints the canonical path of its operand. When the host
        // establishes it, a filesystem effect on the printed path is an
        // effect on that path; otherwise the property stays.
        if effect.operation.domain() == "filesystem"
            && let ResourceExpr::Property { base, name } = &effect.resource
            && name == "realpath"
            && let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } = base.as_ref()
            && let Some((canonical, node)) =
                crate::models::common::observed_canonical_path(self, path, &effect.provenance)
        {
            effect.resource = ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: canonical },
            };
            effect.provenance.push(node);
        }
        // A read of the operand's contents reaches the file its final
        // component points at. Resolve that identity here, before the resource
        // keys a flow frontier or a transfer pairing: a later rewrite of the
        // displayed resource cannot repair an edge already keyed on the
        // lexical spelling. Metadata changes that follow the final link
        // created by this call have already resolved it above.
        if crate::models::common::reads_operand_contents(&effect) {
            let use_site = effect.provenance.clone();
            let nodes =
                crate::models::common::follow_final_link(self, &mut effect.resource, &use_site);
            effect.provenance.extend(nodes);
        }
        if effect.provenance.iter().any(|reference| {
            self.provenance
                .get(reference.0 as usize)
                .is_some_and(|node| {
                    matches!(&node.kind, ProvenanceKind::ModelApplication { model }
                    if model == crate::UNBOUNDED_CREATED_LINK_MODEL)
                })
        }) {
            effect.attributes.insert(
                effinterp_proto::CREATED_LINK_TARGETS_UNBOUNDED.into(),
                AttrValue::Bool(true),
            );
            self.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
                    class: BoundaryClass::Limit,
                    scope: BoundaryScope::Invocation,
                    domains: vec![Domain::new(effect.operation.domain())],
                    affected_resource: Some(effect.resource.clone()),
                    callee: None,
                    provenance: effect.provenance.clone(),
                    limit: Some(effinterp_proto::CREATED_LINK_ALTERNATIVES_LIMIT.into()),
                    detail: Some("created link targets exceed the alternative limit".into()),
                },
                CoverageLevel::Partial,
            );
        }
        // Every other host filesystem effect names its entry, with the
        // parents resolved as that read resolves them, so a write and a later
        // read of one file carry one name wherever a parent is a link.
        let mut spelled = None;
        if effect.operation.domain() == "filesystem"
            && effect.realm.is_host()
            && self.names_by_entry()
            && !crate::models::common::reads_operand_contents(&effect)
            && let Some((path, concrete)) = self.name_by_entry(&mut effect.resource)
        {
            // Whoever labels the effect judges the spelling as well: a
            // protected directory that is itself a link is protected by the
            // name the command wrote, which the resolved one no longer shows.
            effect.attributes.insert(
                crate::models::common::SPELLED_PATH.into(),
                AttrValue::String(path.clone()),
            );
            spelled = concrete.then_some(path);
        }
        // The naming allowance ran out, so this effect, or a lookup since the
        // last one, kept a spelling the host was not asked about. A read
        // named by another spelling of the same file may not meet it. Only
        // the name is unanswered: what the effect is and what it reaches are
        // stated as they were.
        if self.budget.take_naming_refused() {
            self.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
                    class: BoundaryClass::Limit,
                    scope: BoundaryScope::Invocation,
                    domains: vec![Domain::new("filesystem")],
                    affected_resource: None,
                    callee: None,
                    provenance: effect.provenance.clone(),
                    limit: Some("max_observation_requests".to_string()),
                    detail: Some("path name unresolved: limit".to_string()),
                },
                CoverageLevel::Partial,
            );
        }
        // Whatever this effect changes about filesystem topology invalidates
        // reliance on an initial fact about that entry or anything beneath it.
        if matches!(
            effect.operation.as_str(),
            "filesystem.create" | "filesystem.delete" | "filesystem.move"
        ) {
            let change = match effect.operation.as_str() {
                "filesystem.create"
                    if effect.attributes.get("directory") == Some(&AttrValue::Bool(true)) =>
                {
                    crate::nest::TopologyChange::CreatesDirectory
                }
                "filesystem.delete" => crate::nest::TopologyChange::Removes,
                _ => crate::nest::TopologyChange::Other,
            };
            // A later use may ask about the entry under the spelling this
            // effect was renamed from, and that fact is stale as well.
            if let Some(path) = &spelled {
                self.budget
                    .note_topology_mutation(Some(path.as_str()), change);
            }
            match &effect.resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => self
                    .budget
                    .note_topology_mutation(Some(path.as_str()), change),
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
                } => self.budget.note_pattern_mutation(glob, change),
                _ => self.budget.note_topology_mutation(None, change),
            }
        }
        // A recursive write onto a name the host showed missing, as
        // `cp -r src dest` makes, may put a directory there.
        if effect.operation.as_str() == "filesystem.write"
            && effect.realm.is_host()
            && effect.attributes.get("recursive") == Some(&AttrValue::Bool(true))
            && let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } = &effect.resource
            && matches!(
                self.budget.observe_initial_path(path),
                effinterp_proto::ObservationOutcome::Path(fact)
                    if fact.kind == effinterp_proto::PathKind::Missing
            )
        {
            for path in spelled.iter().chain([path]) {
                self.budget.note_copied_tree(path);
            }
        }
        if effect.operation.as_str() == "filesystem.write" && effect.realm.is_host() {
            self.budget.note_write(match &effect.resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => Some(path.as_str()),
                _ => None,
            });
        }
        if retract_invalid_scope_values(&mut effect.resource) {
            effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
            self.boundary(Boundary {
                reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                domains: vec![Domain::new(effect.operation.domain())],
                affected_resource: Some(effect.resource.clone()),
                callee: None,
                provenance: effect.provenance.clone(),
                limit: None,
                detail: Some("invalid resource scope value; affected dimension is unknown".into()),
            });
        }
        let kernel_trigger = effect.operation.as_str() == "filesystem.write"
            && matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if matches!(path.as_str(), "/proc/sysrq-trigger" | "/proc/sys/kernel/sysrq" | "/sys/power/state"));
        let trigger = kernel_trigger.then(|| {
            let mut trigger = effect.clone();
            trigger.operation =
                effinterp_proto::Operation::new(crate::models::system::KERNEL_TRIGGER);
            trigger.attributes.clear();
            trigger.request_assurance = effinterp_proto::RequestAssurance::Conservative;
            trigger
        });
        let mut errors = Vec::new();
        effinterp_proto::validate_effect_resource(
            self.effects.len(),
            &effect.operation,
            &effect.resource,
            &mut errors,
        );
        if let Some(error) = errors.first() {
            let domain = effect.operation.domain().to_string();
            let replacement = unresolved_resource(domain.as_str());
            let detail = format!(
                "{cause}: {op} on {original}",
                cause = untyped_resource_cause(error),
                op = effect.operation.as_str(),
                original = effinterp_proto::display_resource(&effect.resource),
            );
            self.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::UNTYPED_RESOURCE,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    domains: vec![Domain::new(domain)],
                    affected_resource: Some(replacement.clone()),
                    callee: None,
                    provenance: effect.provenance.clone(),
                    limit: None,
                    detail: Some(detail),
                },
                CoverageLevel::Partial,
            );
            effect.resource = replacement;
            effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
        }
        // Stamp the current realm unless the caller set one explicitly (e.g.
        // an ssh model tagging a remote effect while the stack is still host).
        if effect.realm.is_host() {
            effect.realm = self.current_realm();
        }
        effinterp_proto::qualify_scope_origin(&mut effect.resource, &effect.realm);
        let preset_condition = effect.condition.is_some();
        if self.condition_overflow > 0 {
            effect.condition = Some(Condition::Widened);
        }
        if !self.condition_stack.is_empty() {
            effect.condition =
                Condition::compose(effect.condition.iter().chain(self.condition_stack.iter()));
        }
        if effect.condition.as_ref().is_some_and(Condition::is_widened) {
            effect.modality = effinterp_proto::Modality::May;
            effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
        }
        if !self
            .execution_stack
            .iter()
            .all(|node| self.execution_names_program(*node))
            || !effect.provenance.iter().any(|reference| {
                self.provenance
                    .get(reference.0 as usize)
                    .is_some_and(|node| {
                        matches!(node.kind, ProvenanceKind::ModelApplication { .. })
                    })
            })
        {
            effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
        }
        effect.execution = self.current_execution();
        effect.id = Default::default();
        // Prepay both stamping and validation so saturation can still finalize
        // every retained effect. Subject hashing is reserved once per node.
        let first_subject = !self.effect_id_subjects.contains(&effect.execution);
        let subject_bytes = if first_subject {
            effinterp_proto::canonical_json(
                &self.execution_nodes[effect.execution.0 as usize].subject,
            )
            .len() as u64
                + 4 * NODE_BYTES
        } else {
            0
        };
        if !self
            .budget
            .try_charge_steps(2 + u64::from(first_subject) * 2)
        {
            self.note_saturated_at("max_analysis_steps", span);
            return None;
        }
        // Speculative effects are discarded before finalization; only accepted
        // effects need prepaid identity stamping and validation scratch.
        let bytes = retained_bytes(&effect)
            + if self.budget.measuring() {
                0
            } else {
                effect_id_scratch_bytes(&effect) + subject_bytes
            };
        if !self.budget.try_charge_bytes(bytes) {
            self.note_saturated_at("max_analysis_bytes", span);
            return None;
        }
        self.accounted_effect_bytes += bytes;
        self.effect_id_subjects.insert(effect.execution);
        let slot = self.effects.len() as u32;
        self.record_host_source_write(&effect, slot, alias_resource, preset_condition);
        self.effects.push(effect);
        if self.stdout_reaches_launch_stdout
            && let Some(slots) = &mut self.effects_printing_to_launch_stdout
        {
            slots.push(slot);
        }
        if let Some(trigger) = trigger {
            self.effect_in_domain(trigger, "system");
        }
        Some(slot)
    }

    /// Starts recording the effects of commands whose stdout is the stdout
    /// of the launch about to be walked. Returns the enclosing recording,
    /// which `finish_stdout_effect_record` restores.
    pub(crate) fn begin_stdout_effect_record(&mut self) -> (Option<Vec<u32>>, bool) {
        let outer = (
            self.effects_printing_to_launch_stdout.replace(Vec::new()),
            self.stdout_reaches_launch_stdout,
        );
        self.stdout_reaches_launch_stdout = true;
        outer
    }

    /// Ends the recording `begin_stdout_effect_record` started and returns
    /// the slots of the effects that printed to the launch's stdout.
    pub(crate) fn finish_stdout_effect_record(
        &mut self,
        outer: (Option<Vec<u32>>, bool),
    ) -> Vec<u32> {
        let (slots, reaches) = outer;
        self.stdout_reaches_launch_stdout = reaches;
        std::mem::replace(&mut self.effects_printing_to_launch_stdout, slots).unwrap_or_default()
    }

    /// The number of effects emitted so far. The flow builder snapshots this
    /// around a stage to learn which effect occurrences the stage produced.
    pub fn effects_len(&self) -> usize {
        self.effects.len()
    }

    /// The effects recorded from slot `start` on.
    pub(crate) fn effects_since(&self, start: usize) -> &[Effect] {
        self.effects.get(start..).unwrap_or_default()
    }

    /// The operation string of an emitted effect, for the flow builder to bind
    /// a stage's effects to its ports (e.g. cat's `filesystem.read` → stdout).
    pub fn effect_operation(&self, index: usize) -> Option<&str> {
        self.effects.get(index).map(|e| e.operation.0.as_str())
    }

    pub(crate) fn effect_resource(&self, index: usize) -> Option<&ResourceExpr> {
        self.effects.get(index).map(|effect| &effect.resource)
    }

    /// Whether a content write still reaches the selected shell file: a write
    /// to it, or a write to a pattern under its bound directory, such as an
    /// extraction into that directory, that nothing which may have reached
    /// the file replaced or removed since. Writes and removals of a provably
    /// different file, such as `2>/dev/null`, a log file or a sibling under
    /// the same directory, are passed over as they are for a literal path.
    /// The current execution's own writes are its outputs, not what its
    /// inputs read: a model states each reading of one command, such as both
    /// tar dialects, after another.
    pub(crate) fn has_bound_shell_write(&self, path: &ResourceExpr) -> bool {
        let realm = self.current_realm();
        let execution = self.current_execution();
        let platform = self.path_platform();
        let text = path.bound_shell_path_text(platform);
        let covers = |resource: &ResourceExpr| {
            resource.bound_shell_path_text(platform) == text
                || resource
                    .bound_shell_path_glob(platform)
                    .zip(text.as_deref())
                    .is_some_and(|(glob, text)| {
                        effinterp_proto::glob_match(&glob, text) == Ok(true)
                    })
        };
        for effect in self
            .effects
            .iter()
            .rev()
            .filter(|effect| effect.realm == realm && effect.execution != execution)
        {
            let selected = covers(&effect.resource);
            let may_reach = || {
                selected
                    || text
                        .as_deref()
                        .is_none_or(|text| may_reach_bound_file(&effect.resource, text, platform))
            };
            match effect.operation.as_str() {
                "filesystem.write" if selected => return true,
                "filesystem.write" | "filesystem.delete" | "filesystem.move" if may_reach() => {
                    return false;
                }
                _ => {}
            }
        }
        false
    }

    pub(crate) fn effect_at(&self, index: usize) -> Option<&Effect> {
        self.effects.get(index)
    }

    pub(crate) fn effect_request_is_exact(&self, index: usize) -> bool {
        self.effects.get(index).is_some_and(|effect| {
            effect.request_assurance == effinterp_proto::RequestAssurance::Exact
        })
    }

    pub(crate) fn effect_provenance(&self, index: usize) -> Option<&[ProvenanceRef]> {
        self.effects
            .get(index)
            .map(|effect| effect.provenance.as_slice())
    }

    pub(crate) fn effect_execution(&self, index: usize) -> Option<ExecutionNodeRef> {
        self.effects.get(index).map(|effect| effect.execution)
    }

    pub(crate) fn effect_string_attribute(&self, index: usize, name: &str) -> Option<&str> {
        match self.effects.get(index)?.attributes.get(name)? {
            AttrValue::String(value) => Some(value),
            _ => None,
        }
    }

    /// Whether the effect at slot `index` carries the boolean attribute
    /// `name` set to true.
    pub(crate) fn effect_flag_attribute(&self, index: usize, name: &str) -> bool {
        self.effects
            .get(index)
            .and_then(|effect| effect.attributes.get(name))
            == Some(&AttrValue::Bool(true))
    }

    /// Record that `execution`'s model was also read without the words at
    /// `removed` of `argv`.
    pub(crate) fn record_reading_without(
        &mut self,
        execution: ExecutionNodeRef,
        argv: Vec<crate::word::Word>,
        removed: Vec<usize>,
    ) {
        self.readings_without.insert(execution, (argv, removed));
    }

    /// How many argument rejections models have stated, and what the ones
    /// from `from` on said.
    pub(crate) fn argument_rejections_len(&self) -> usize {
        self.argument_rejections.len()
    }

    pub(crate) fn argument_rejections_from(&self, from: usize) -> &[String] {
        &self.argument_rejections[from..]
    }

    /// Record that the model at `model` does not know, or rejects as
    /// written, the word at `index` of the argv it reads.
    pub(crate) fn reject_argument(&mut self, model: ProvenanceRef, index: u32) {
        self.rejected_arguments.push((model, index));
    }

    /// How many argv positions models have stated as rejected, and the ones
    /// `model` stated from `from` on, in argv order.
    pub(crate) fn rejected_arguments_len(&self) -> usize {
        self.rejected_arguments.len()
    }

    pub(crate) fn rejected_arguments_from(&self, from: usize, model: ProvenanceRef) -> Vec<u32> {
        let mut positions = self.rejected_arguments[from..]
            .iter()
            .filter(|(node, _)| *node == model)
            .map(|(_, index)| *index)
            .collect::<Vec<_>>();
        positions.sort_unstable();
        positions.dedup();
        positions
    }

    /// The readings without rejected words of `executions`: each argv as
    /// written and the positions it was read without.
    pub(crate) fn readings_without(
        &self,
        executions: impl IntoIterator<Item = ExecutionNodeRef>,
    ) -> Vec<&(Vec<crate::word::Word>, Vec<usize>)> {
        executions
            .into_iter()
            .filter_map(|execution| self.readings_without.get(&execution))
            .collect()
    }

    /// A model may record a refusal without dropping the effects of the
    /// reading that requests the work. Match the argv provenance as well
    /// as the execution so in-process models cannot mark their caller.
    pub(crate) fn argument_rejection(&mut self, model: ProvenanceRef, detail: &str) {
        self.argument_rejections.push(detail.to_owned());
        let Some(head) = self.provenance[model.0 as usize].antecedents.first() else {
            return;
        };
        if let Some(process) = (0..self.effects_len()).rev().find(|&index| {
            self.effect_execution(index) == Some(self.current_execution())
                && self.effect_operation(index) == Some("process.exec")
                && self
                    .effect_provenance(index)
                    .is_some_and(|p| p.contains(head))
        }) {
            self.extend_effect_evidence(
                process,
                [(
                    "argument_rejection".into(),
                    AttrValue::String(detail.into()),
                )],
            );
        }
    }

    /// Attach evidence to an existing conservative effect, within the
    /// analysis budget. Keep related attributes together on budget refusal.
    pub(crate) fn extend_effect_evidence(
        &mut self,
        index: usize,
        attributes: impl AsRef<[(String, AttrValue)]> + IntoIterator<Item = (String, AttrValue)>,
    ) {
        fn value_bytes(value: &AttrValue) -> u64 {
            match value {
                AttrValue::String(text) => text.len() as u64,
                AttrValue::List(values) => values
                    .iter()
                    .map(|value| NODE_BYTES + value_bytes(value))
                    .sum(),
                _ => 0,
            }
        }
        let bytes = attributes
            .as_ref()
            .iter()
            .map(|(name, value)| NODE_BYTES + name.len() as u64 + value_bytes(value))
            .sum();
        if self.budget.try_charge_bytes(bytes) {
            self.accounted_effect_bytes += bytes;
            self.effects[index].attributes.extend(attributes);
        }
    }

    /// Narrow the filesystem glob effect `index` selects to a subset of its
    /// matches that no name test chose (`FsSubset::Unnamed`), as a loop
    /// bound to the glob reaches only the entries it runs for before a
    /// `break`.
    pub(crate) fn narrow_effect_to_unnamed_subset(&mut self, index: usize) {
        if let Some(Effect {
            resource:
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath { narrowing, .. },
                },
            ..
        }) = self.effects.get_mut(index)
        {
            narrowing.subset = effinterp_proto::FsSubset::Unnamed;
        }
    }

    pub(crate) fn set_effect_string_attribute(&mut self, index: usize, name: &str, value: &str) {
        if let Some(effect) = self.effects.get_mut(index) {
            let changed = !matches!(
                effect.attributes.get(name),
                Some(AttrValue::String(current)) if current == value
            );
            effect
                .attributes
                .insert(name.to_string(), AttrValue::String(value.to_string()));
            // Flow classification may rewrite a model's source label after
            // observing the actual descriptor wiring. That is new semantic
            // interpretation, so it cannot retain a producer's request proof.
            if changed {
                effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
            }
        }
    }

    /// Set an attribute the effect's own model states once it has emitted
    /// the effect, as a request's certified authentication header: the
    /// effect's request assurance stays as the model stated it.
    pub(crate) fn set_model_effect_attribute(
        &mut self,
        index: usize,
        name: &str,
        value: AttrValue,
    ) {
        if let Some(effect) = self.effects.get_mut(index) {
            effect.attributes.insert(name.to_string(), value);
        }
    }

    /// Set an attribute that a later reading of the invocation learned (a
    /// flow classification, a request item's role), as
    /// `set_effect_string_attribute` sets a label.
    pub(crate) fn set_effect_attribute(&mut self, index: usize, name: &str, value: AttrValue) {
        if let Some(effect) = self.effects.get_mut(index)
            && effect.attributes.insert(name.to_string(), value.clone()) != Some(value)
        {
            effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
        }
    }
}

/// Whether a write or removal of `resource` may have reached the bound shell
/// file whose path text is `text`. A concrete path is another file, and so is
/// a bound path that neither is the file nor holds it. An unresolved path
/// reaches it only where its literal tail is the file's own tail or one of
/// its directories; any other spelling may be the file.
fn may_reach_bound_file(
    resource: &ResourceExpr,
    text: &str,
    platform: effinterp_proto::PathPlatform,
) -> bool {
    let reaches_tail = |tail: &str| {
        let tail = tail.trim_end_matches('/');
        text.ends_with(tail) || text.contains(&format!("{tail}/"))
    };
    match resource {
        ResourceExpr::Concrete { .. } => false,
        _ if resource.is_bound_shell_path() => resource
            .bound_shell_path_text(platform)
            .is_none_or(|other| text.starts_with(&format!("{}/", other.trim_end_matches('/')))),
        ResourceExpr::Join { parts } => match parts.last() {
            Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: tail },
            }) if tail.starts_with('/') && tail.len() > 1 => reaches_tail(tail),
            _ => true,
        },
        _ => true,
    }
}

fn untyped_resource_cause(error: &ValidationError) -> String {
    match error {
        ValidationError::EmptyResourceIdentity { .. } => "empty_resource_identity".to_string(),
        ValidationError::IncompatibleResourceFamily { identity, .. } => {
            format!("incompatible_resource_family:{identity}")
        }
        ValidationError::EmptyResourceParts { .. } => "empty_resource_parts".to_string(),
        ValidationError::InvalidPattern { .. } => "invalid_pattern".to_string(),
        ValidationError::EmptyPattern { .. } => "empty_pattern".to_string(),
        // Future validate_effect_resource error classes still degrade; never
        // panic on the untyped-resource path.
        _ => "invalid_effect_resource".to_string(),
    }
}

// Invalid supplied scope must not erase a known resource name or its other dimensions.
fn retract_invalid_scope_values(resource: &mut ResourceExpr) -> bool {
    let mut retracted = false;
    match resource {
        ResourceExpr::Concrete { identity } => {
            if let Some(scope) = identity.scope_mut() {
                for (dimension, value) in &mut scope.identity {
                    if !scope.kind.valid_scope_value(*dimension, value) {
                        *value = effinterp_proto::ScopeValue::Unknown;
                        retracted = true;
                    }
                }
            }
        }
        ResourceExpr::Union {
            alternatives: parts,
        }
        | ResourceExpr::Join { parts } => {
            for part in parts {
                retracted |= retract_invalid_scope_values(part);
            }
        }
        ResourceExpr::Property { base, .. } => {
            retracted |= retract_invalid_scope_values(base);
        }
        _ => {}
    }
    retracted
}
