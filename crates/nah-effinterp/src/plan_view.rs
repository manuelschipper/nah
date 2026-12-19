//! Immutable indexed access to one validated engine plan and its decision snapshot.
//!
//! The bridge constructs this view once after observation binding. Indexes retain
//! the plan's typed expressions and open vocabularies; they never render resources,
//! inspect the host, or dispatch on guard names.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};

use nah_proto::ctx::{AbsolutePath, Ctx, Platform};
use nah_proto::effect_annotation::EffectAnnotation;
use nah_proto::observation::{
    ArchiveMember, Observation, ObservationQuery, ObservationValue, Observed, PathObservation,
    Root, RootKind,
};
use nah_proto::runtime_protection::SelfProtectionProjection;

/// Returns the archive member listing for the exact requested archive and ZIP-only mode.
pub(crate) fn observed_archive_members<'a>(
    observation: &'a Observation,
    archive: &str,
    zip_only: bool,
) -> Option<&'a [ArchiveMember]> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match (fact.query(), fact.value()) {
            (
                ObservationQuery::ArchiveMembers {
                    archive: asked,
                    zip_only: asked_zip_only,
                    ..
                },
                ObservationValue::ArchiveMembers {
                    observed: Observed::Ok { value },
                },
            ) if asked.as_str() == archive && *asked_zip_only == zip_only => Some(value.as_slice()),
            _ => None,
        })
}

/// Index of a resource expression and realm within this plan view.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ResourceId(u32);

/// Whether path evidence concerns the directory entry or the target reached through a link.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum PathSelection {
    Entry,
    FollowedTarget,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BoundaryClass {
    Unmodeled,
    Unresolved,
    Limit,
    ParseFailure,
    Unsupported,
}

impl From<effinterp_proto::BoundaryClass> for BoundaryClass {
    fn from(value: effinterp_proto::BoundaryClass) -> Self {
        match value {
            effinterp_proto::BoundaryClass::Unmodeled => Self::Unmodeled,
            effinterp_proto::BoundaryClass::Unresolved => Self::Unresolved,
            effinterp_proto::BoundaryClass::Limit => Self::Limit,
            effinterp_proto::BoundaryClass::ParseFailure => Self::ParseFailure,
            effinterp_proto::BoundaryClass::Unsupported => Self::Unsupported,
        }
    }
}

/// Borrowed resource expression and execution realm, without rendering or deduplication.
pub(crate) struct IndexedResource<'a> {
    /// The typed resource expression from the engine plan.
    pub(crate) expression: &'a effinterp_proto::ResourceExpr,
    /// Execution realm of the resource expression.
    pub(crate) realm: &'a effinterp_proto::ExecutionRealm,
}

/// Host authority for path classification, derived from context and the decision observation.
pub(crate) struct AuthorityContext {
    platform: Platform,
    home: AbsolutePath,
    workspace_roots: Vec<AbsolutePath>,
    observed_roots: Option<Vec<Root>>,
    critical_paths: Vec<AbsolutePath>,
    installed_executables: Vec<AbsolutePath>,
    managed_runtimes: Vec<String>,
}

impl AuthorityContext {
    /// Derives host authority from the decision context, observed roots and self-protection projection.
    pub(crate) fn new(
        ctx: &Ctx,
        observation: &Observation,
        self_protection: &SelfProtectionProjection,
    ) -> Self {
        let observed_roots = crate::annotate::observed_roots(observation);
        let workspace_roots = observed_roots
            .iter()
            .flatten()
            .filter(|root| root.kind() == RootKind::Project)
            .map(|root| root.path().clone())
            .collect();
        let platform = ctx.platform();
        let standard_programs =
            nah_proto::labels::lexical_path::installed_binary_paths(ctx.home().as_str(), platform);
        let mut installed_executables = self_protection.installed_executables().to_vec();
        installed_executables.extend(observation.facts().iter().filter_map(|fact| {
            let (
                ObservationQuery::Path { requested, .. },
                ObservationValue::Path {
                    observed: Observed::Ok { value },
                },
            ) = (fact.query(), fact.value())
            else {
                return None;
            };
            let realpath = value.realpath()?;
            (realpath.as_str() != requested
                && value.target_kind().unwrap_or(value.kind())
                    == nah_proto::observation::PathKind::File
                && standard_programs.contains(requested))
            .then(|| realpath.clone())
        }));
        installed_executables.sort();
        installed_executables.dedup();
        Self {
            platform,
            home: ctx.home().clone(),
            workspace_roots,
            observed_roots,
            critical_paths: self_protection.protected_paths().to_vec(),
            installed_executables,
            managed_runtimes: self_protection.managed_runtimes().to_vec(),
        }
    }

    /// The host path platform used for classification and resource binding.
    pub(crate) const fn platform(&self) -> Platform {
        self.platform
    }

    /// The home directory of the deciding host.
    pub(crate) fn home(&self) -> &AbsolutePath {
        &self.home
    }

    /// Positive root evidence, whether or not the whole root set is known.
    pub(crate) fn observed_roots(&self) -> &[Root] {
        self.observed_root_set().unwrap_or_default()
    }

    /// The successful root observation, including an observed empty set.
    /// Absence cannot establish that a selection is outside a project.
    pub(crate) fn observed_root_set(&self) -> Option<&[Root]> {
        self.observed_roots.as_deref()
    }

    /// Paths protected by the runtime self-protection projection.
    pub(crate) fn critical_paths(&self) -> &[AbsolutePath] {
        &self.critical_paths
    }

    /// The deciding binary's paths and targets of observed standard installs.
    pub(crate) fn installed_executables(&self) -> &[AbsolutePath] {
        &self.installed_executables
    }

    /// The runtimes this machine's managed install runs Nah for.
    pub(crate) fn managed_runtimes(&self) -> &[String] {
        &self.managed_runtimes
    }

    fn validate_indexes(&self) {
        debug_assert!(self.workspace_roots.iter().all(|workspace| {
            self.observed_roots()
                .iter()
                .any(|root| root.kind() == RootKind::Project && root.path() == workspace)
        }));
    }
}

struct EffectIndex<'a> {
    exact: BTreeMap<String, Vec<usize>>,
    family: BTreeMap<String, Vec<usize>>,
    executions: BTreeMap<effinterp_proto::ExecutionNodeRef, Vec<usize>>,
    ids: HashMap<&'a effinterp_proto::EffectId, usize>,
}

impl<'a> EffectIndex<'a> {
    fn new(plan: &'a effinterp_proto::Plan) -> Self {
        let mut exact = BTreeMap::<String, Vec<usize>>::new();
        let mut family = BTreeMap::<String, Vec<usize>>::new();
        let mut executions = BTreeMap::<effinterp_proto::ExecutionNodeRef, Vec<usize>>::new();
        let mut ids = HashMap::with_capacity(plan.effects.len());
        for (index, effect) in plan.effects.iter().enumerate() {
            ids.entry(&effect.id).or_insert(index);
            let operation = effect.operation.as_str();
            exact.entry(operation.to_owned()).or_default().push(index);
            executions.entry(effect.execution).or_default().push(index);
            let mut end = operation.len();
            loop {
                family
                    .entry(operation[..end].to_owned())
                    .or_default()
                    .push(index);
                let Some(next) = operation[..end].rfind('.') else {
                    break;
                };
                end = next;
            }
        }
        Self {
            exact,
            family,
            executions,
            ids,
        }
    }
}

struct ResourceIndex<'a> {
    resources: Vec<IndexedResource<'a>>,
    effects: Vec<ResourceId>,
    occurrences: BTreeMap<effinterp_proto::OccurrenceId, ResourceId>,
}

impl<'a> ResourceIndex<'a> {
    fn new(plan: &'a effinterp_proto::Plan) -> Self {
        let mut resources = Vec::new();
        let mut add = |expression: &'a effinterp_proto::ResourceExpr,
                       realm: &'a effinterp_proto::ExecutionRealm| {
            let id = ResourceId(resources.len() as u32);
            resources.push(IndexedResource { expression, realm });
            id
        };
        let effects = plan
            .effects
            .iter()
            .map(|effect| add(&effect.resource, &effect.realm))
            .collect();
        for node in &plan.execution_graph.nodes {
            for expression in node
                .argv
                .iter()
                .chain(node.cwd.iter())
                .chain(node.environment.values().flatten())
            {
                add(expression, &node.realm);
            }
        }
        for boundary in &plan.boundaries {
            if let Some(expression) = &boundary.affected_resource {
                add(expression, &effinterp_proto::ExecutionRealm::Host);
            }
        }
        let mut occurrences = BTreeMap::new();
        if let Some(graph) = &plan.causality.graph {
            for node in &graph.nodes {
                let expression = match &node.occurrence {
                    effinterp_proto::OccurrenceKind::Value { value } => Some(value),
                    effinterp_proto::OccurrenceKind::ResourceInteraction { resource, .. } => {
                        Some(resource)
                    }
                    effinterp_proto::OccurrenceKind::Port { .. }
                    | effinterp_proto::OccurrenceKind::Boundary { .. } => None,
                };
                if let Some(expression) = expression {
                    occurrences.insert(node.id.clone(), add(expression, &node.realm));
                }
            }
        }
        Self {
            resources,
            effects,
            occurrences,
        }
    }
}

/// Execution node with borrowed context for resolving resource expressions in its own realm.
pub(crate) struct ExecutionBinding<'a> {
    node: &'a effinterp_proto::ExecutionNode,
    /// Working directory expression for this execution, if supplied.
    pub(crate) cwd: Option<&'a effinterp_proto::ResourceExpr>,
    /// Environment bindings for this execution; a missing value denotes an unset binding.
    pub(crate) environment: &'a BTreeMap<String, Option<effinterp_proto::ResourceExpr>>,
    /// Execution realm of the bound node.
    pub(crate) realm: &'a effinterp_proto::ExecutionRealm,
}

impl std::ops::Deref for ExecutionBinding<'_> {
    type Target = effinterp_proto::ExecutionNode;

    fn deref(&self) -> &Self::Target {
        self.node
    }
}

struct ExecutionIndex<'a> {
    bindings: Vec<ExecutionBinding<'a>>,
    parent_edges: Vec<Option<usize>>,
}

impl<'a> ExecutionIndex<'a> {
    fn new(plan: &'a effinterp_proto::Plan) -> Self {
        let bindings = plan
            .execution_graph
            .nodes
            .iter()
            .map(|node| ExecutionBinding {
                node,
                cwd: node.cwd.as_ref(),
                environment: &node.environment,
                realm: &node.realm,
            })
            .collect();
        let mut parent_edges = vec![None; plan.execution_graph.nodes.len()];
        for (index, edge) in plan.execution_graph.edges.iter().enumerate() {
            if !edge.cycle {
                parent_edges[edge.to.0 as usize].get_or_insert(index);
            }
        }
        Self {
            bindings,
            parent_edges,
        }
    }
}

struct BoundaryIndex {
    class: BTreeMap<BoundaryClass, Vec<usize>>,
    domain: BTreeMap<String, Vec<usize>>,
}

impl BoundaryIndex {
    fn new(plan: &effinterp_proto::Plan) -> Self {
        let mut class = BTreeMap::<BoundaryClass, Vec<usize>>::new();
        let mut domain = BTreeMap::<String, Vec<usize>>::new();
        for (index, boundary) in plan.boundaries.iter().enumerate() {
            class.entry(boundary.class.into()).or_default().push(index);
            for value in &boundary.domains {
                domain.entry(value.0.clone()).or_default().push(index);
            }
        }
        Self { class, domain }
    }
}

struct CausalIndex {
    nodes: BTreeMap<effinterp_proto::OccurrenceId, usize>,
    operations: BTreeMap<String, Vec<usize>>,
    executions: BTreeMap<effinterp_proto::ExecutionNodeRef, Vec<usize>>,
    outgoing: BTreeMap<effinterp_proto::OccurrenceId, Vec<usize>>,
    incoming: BTreeMap<effinterp_proto::OccurrenceId, Vec<usize>>,
}

impl CausalIndex {
    fn new(plan: &effinterp_proto::Plan) -> Self {
        let mut nodes = BTreeMap::new();
        let mut operations = BTreeMap::<String, Vec<usize>>::new();
        let mut executions = BTreeMap::<effinterp_proto::ExecutionNodeRef, Vec<usize>>::new();
        let mut outgoing = BTreeMap::<effinterp_proto::OccurrenceId, Vec<usize>>::new();
        let mut incoming = BTreeMap::<effinterp_proto::OccurrenceId, Vec<usize>>::new();
        if let Some(graph) = &plan.causality.graph {
            for (index, node) in graph.nodes.iter().enumerate() {
                nodes.insert(node.id.clone(), index);
                if let effinterp_proto::OccurrenceKind::ResourceInteraction { operation, .. } =
                    &node.occurrence
                {
                    operations
                        .entry(operation.as_str().to_owned())
                        .or_default()
                        .push(index);
                }
                if let Some(execution) = node.execution {
                    executions.entry(execution).or_default().push(index);
                }
            }
            for (index, edge) in graph.edges.iter().enumerate() {
                outgoing.entry(edge.from.clone()).or_default().push(index);
                incoming.entry(edge.to.clone()).or_default().push(index);
            }
        }
        Self {
            nodes,
            operations,
            executions,
            outgoing,
            incoming,
        }
    }
}

/// Indexes one validated plan and its immutable decision observation for the bridge.
pub(crate) struct PlanView<'a> {
    plan: &'a effinterp_proto::Plan,
    entry_shell_order: OnceCell<Option<effinterp_engine::ShellCommandOrder>>,
    entry_shell_positions: OnceCell<crate::bridge::EntryShellPositions>,
    execution_owners: OnceCell<crate::bridge::ExecutionOwners>,
    identified_executions: OnceCell<Vec<bool>>,
    observation: &'a Observation,
    authority: AuthorityContext,
    effects: EffectIndex<'a>,
    resources: ResourceIndex<'a>,
    executions: ExecutionIndex<'a>,
    boundaries: BoundaryIndex,
    causality: CausalIndex,
    interactions: effinterp_proto::EffectInteractions<'a>,
    annotations: Vec<OnceCell<EffectAnnotation>>,
    /// Each path observation by the path it answers, keyed by one spelling
    /// (`observed_path_key`): a Windows label spells `C:\Users\me` where
    /// the plan, and so the request, spells `C:/Users/me`.
    observed_paths: BTreeMap<Cow<'a, str>, &'a Observed<PathObservation>>,
    /// The link-following listing of a path whose own observation follows no
    /// link because a move or a delete names it, keyed the same way.
    followed_paths: BTreeMap<Cow<'a, str>, &'a Observed<PathObservation>>,
}

impl<'a> PlanView<'a> {
    /// Builds indexes over the validated plan and its bound host observation once per conversion.
    pub(crate) fn new(
        plan: &'a effinterp_proto::Plan,
        observation: &'a Observation,
        context: &'a Ctx,
        self_protection: &SelfProtectionProjection,
    ) -> Self {
        let authority = AuthorityContext::new(context, observation, self_protection);
        let mut observed_paths = BTreeMap::new();
        let mut followed_paths = BTreeMap::new();
        for fact in observation.facts() {
            if let (
                ObservationQuery::Path { key, requested, .. },
                ObservationValue::Path { observed },
            ) = (fact.query(), fact.value())
            {
                let paths = if key.ends_with(crate::observation_request::FOLLOWED_KEY_SUFFIX) {
                    &mut followed_paths
                } else {
                    &mut observed_paths
                };
                // Two spellings of one path answer the same question; an
                // answer the host gave wins over one it could not.
                paths
                    .entry(observed_path_key(requested.as_str(), authority.platform()))
                    .and_modify(|kept: &mut &Observed<PathObservation>| {
                        if matches!(kept, Observed::Error { .. }) {
                            *kept = observed;
                        }
                    })
                    .or_insert(observed);
            }
        }
        authority.validate_indexes();
        let view = Self {
            plan,
            entry_shell_order: OnceCell::new(),
            entry_shell_positions: OnceCell::new(),
            execution_owners: OnceCell::new(),
            identified_executions: OnceCell::new(),
            observation,
            authority,
            effects: EffectIndex::new(plan),
            resources: ResourceIndex::new(plan),
            executions: ExecutionIndex::new(plan),
            boundaries: BoundaryIndex::new(plan),
            causality: CausalIndex::new(plan),
            interactions: effinterp_proto::EffectInteractions::of_plan(plan),
            annotations: (0..plan.effects.len()).map(|_| OnceCell::new()).collect(),
            observed_paths,
            followed_paths,
        };
        view.validate_indexes();
        view
    }

    fn validate_indexes(&self) {
        debug_assert_eq!(
            self.effects.exact.values().map(Vec::len).sum::<usize>(),
            self.plan.effects.len()
        );
        debug_assert!(self.effects.family.iter().all(|(family, indices)| {
            indices.iter().all(|index| {
                let operation = self.plan.effects[*index].operation.as_str();
                operation == family
                    || operation
                        .strip_prefix(family)
                        .is_some_and(|rest| rest.starts_with('.'))
            })
        }));
        debug_assert_eq!(
            self.boundaries.class.values().map(Vec::len).sum::<usize>(),
            self.plan.boundaries.len()
        );
        debug_assert!(self.executions.bindings.iter().all(|binding| {
            binding.cwd == binding.node.cwd.as_ref()
                && binding.environment == &binding.node.environment
                && binding.realm == &binding.node.realm
        }));
        debug_assert!(self.observed_paths.len() <= self.observation.facts().len());
        if let Some(graph) = &self.plan.causality.graph {
            debug_assert_eq!(
                self.causality
                    .outgoing
                    .values()
                    .map(Vec::len)
                    .sum::<usize>(),
                graph.edges.len()
            );
            debug_assert_eq!(
                self.causality
                    .incoming
                    .values()
                    .map(Vec::len)
                    .sum::<usize>(),
                graph.edges.len()
            );
            debug_assert!(self.causality.operations.values().flatten().all(|index| {
                matches!(
                    graph.nodes[*index].occurrence,
                    effinterp_proto::OccurrenceKind::ResourceInteraction { .. }
                )
            }));
            if let Some(edge) = graph.edges.first() {
                debug_assert!(
                    effinterp_trace::causal_path_in_graph(graph, &edge.from, &edge.to).is_some()
                );
            }
        }
    }

    /// The original validated engine plan, borrowed without projection.
    pub(crate) fn plan(&self) -> &'a effinterp_proto::Plan {
        self.plan
    }

    /// The parsed ordering of the entry execution if it is a supported shell subject.
    pub(crate) fn entry_shell_order(&self) -> Option<&effinterp_engine::ShellCommandOrder> {
        self.entry_shell_order
            .get_or_init(|| {
                crate::bridge::parsed_shell_order(self.plan, self.plan.execution_graph.entry)
            })
            .as_ref()
    }

    /// Lazily computed entry-shell command positions derived from the plan.
    pub(crate) fn entry_shell_positions(&self) -> &crate::bridge::EntryShellPositions {
        self.entry_shell_positions
            .get_or_init(|| crate::bridge::EntryShellPositions::new(self))
    }

    /// The branch conditions each record of the plan runs under.
    /// Whether the program that runs `execution` is established: it and every
    /// launch above it are exact
    /// ([`effinterp_proto::ExecutionGraph::identified_selections`]). A named
    /// launch (`"$d/rm"`) is not, so it supports no excuse.
    pub(crate) fn execution_identified(
        &self,
        execution: effinterp_proto::ExecutionNodeRef,
    ) -> bool {
        self.identified_executions
            .get_or_init(|| self.plan.execution_graph.identified_selections())
            .get(execution.0 as usize)
            == Some(&true)
    }

    pub(crate) fn execution_owners(&self) -> &crate::bridge::ExecutionOwners {
        self.execution_owners
            .get_or_init(|| crate::bridge::ExecutionOwners::new(self))
    }

    /// Host authority used by the view for resource and effect annotations.
    pub(crate) fn authority(&self) -> &AuthorityContext {
        &self.authority
    }

    /// Drop the observed project roots, for startup code: it runs from a
    /// directory, and so a project, unknown when it is written.
    pub(crate) fn forget_roots_for_startup_code(&mut self) {
        self.authority.observed_roots = None;
        self.authority.workspace_roots.clear();
    }

    /// Effects matching exactly the supplied operation name, in plan order.
    pub(crate) fn effects_exact(
        &self,
        operation: &str,
    ) -> impl Iterator<Item = &'a effinterp_proto::Effect> {
        self.effects
            .exact
            .get(operation)
            .into_iter()
            .flatten()
            .map(|index| &self.plan.effects[*index])
    }

    /// The effect `id` names. Label queries ask it once per path an effect
    /// selects, so it is looked up rather than searched for.
    pub(crate) fn effect_with_id(
        &self,
        id: &effinterp_proto::EffectId,
    ) -> Option<&'a effinterp_proto::Effect> {
        self.effects
            .ids
            .get(id)
            .map(|index| &self.plan.effects[*index])
    }

    /// Every effect paired with its position in the plan.
    pub(crate) fn effects(&self) -> impl Iterator<Item = (usize, &'a effinterp_proto::Effect)> {
        self.plan.effects.iter().enumerate()
    }

    /// Plan effect indices matching exactly the supplied operation name.
    pub(crate) fn effect_indices_exact(&self, operation: &str) -> impl Iterator<Item = usize> + '_ {
        self.effects
            .exact
            .get(operation)
            .into_iter()
            .flatten()
            .copied()
    }

    /// Plan effect indices in the operation family, including its dotted descendants.
    pub(crate) fn effect_indices_family(&self, family: &str) -> impl Iterator<Item = usize> + '_ {
        self.effects
            .family
            .get(family)
            .into_iter()
            .flatten()
            .copied()
    }

    /// Effects attributed to the specified execution node, in plan order.
    pub(crate) fn effects_for_execution(
        &self,
        execution: effinterp_proto::ExecutionNodeRef,
    ) -> impl Iterator<Item = &'a effinterp_proto::Effect> {
        self.effects
            .executions
            .get(&execution)
            .into_iter()
            .flatten()
            .map(|index| &self.plan.effects[*index])
    }

    /// Plan-view resource ID for the effect at the supplied plan index.
    pub(crate) fn effect_resource_id(&self, index: usize) -> ResourceId {
        self.resources.effects[index]
    }

    /// The resource expression and realm for a plan-view-local resource ID.
    pub(crate) fn resource(&self, id: ResourceId) -> &IndexedResource<'a> {
        &self.resources.resources[id.0 as usize]
    }

    /// Plan-view resource ID for a causal occurrence that carries a resource expression.
    pub(crate) fn occurrence_resource_id(
        &self,
        id: &effinterp_proto::OccurrenceId,
    ) -> Option<ResourceId> {
        self.resources.occurrences.get(id).copied()
    }

    /// Execution binding indexed by the engine execution-node reference.
    pub(crate) fn execution(&self, id: effinterp_proto::ExecutionNodeRef) -> &ExecutionBinding<'a> {
        &self.executions.bindings[id.0 as usize]
    }

    /// Every execution binding paired with its position in the execution graph.
    pub(crate) fn executions(&self) -> impl Iterator<Item = (usize, &ExecutionBinding<'a>)> {
        self.executions.bindings.iter().enumerate()
    }

    /// Subject-derived matcher bindings for each execution, using the deciding host platform.
    pub(crate) fn matcher_bindings(
        &self,
    ) -> BTreeMap<effinterp_proto::ExecutionNodeRef, effinterp_proto::Bindings> {
        self.executions()
            .map(|(index, execution)| {
                let mut bindings = effinterp_proto::Bindings::from_subject(&execution.subject);
                bindings.platform = if self.authority.platform() == Platform::Windows {
                    effinterp_proto::PathPlatform::Windows
                } else {
                    effinterp_proto::PathPlatform::Posix
                };
                (effinterp_proto::ExecutionNodeRef(index as u32), bindings)
            })
            .collect()
    }

    /// First incoming non-cycle execution edge in plan order, if one exists.
    pub(crate) fn parent_edge(
        &self,
        id: effinterp_proto::ExecutionNodeRef,
    ) -> Option<&'a effinterp_proto::ExecutionEdge> {
        self.executions.parent_edges[id.0 as usize]
            .map(|index| &self.plan.execution_graph.edges[index])
    }

    /// Every boundary paired with its position in the engine plan.
    pub(crate) fn boundaries(
        &self,
    ) -> impl Iterator<Item = (usize, &'a effinterp_proto::Boundary)> {
        self.plan.boundaries.iter().enumerate()
    }

    /// Boundaries whose stated affected domains include the supplied name.
    pub(crate) fn boundaries_in_domain(
        &self,
        domain: &str,
    ) -> impl Iterator<Item = &'a effinterp_proto::Boundary> {
        self.boundaries
            .domain
            .get(domain)
            .into_iter()
            .flatten()
            .map(|index| &self.plan.boundaries[*index])
    }

    /// Causal occurrence identified by the engine occurrence ID, if the graph carries it.
    pub(crate) fn causal_node(
        &self,
        id: &effinterp_proto::OccurrenceId,
    ) -> Option<&'a effinterp_proto::OccurrenceNode> {
        let graph = self.plan.causality.graph.as_ref()?;
        self.causality
            .nodes
            .get(id)
            .map(|index| &graph.nodes[*index])
    }

    /// The resource interaction the plan names as the effect's at `effect`
    /// in `plan.effects`; none without causal detail or past a node-limit loss.
    pub(crate) fn effect_interaction(
        &self,
        effect: usize,
    ) -> Option<&'a effinterp_proto::OccurrenceNode> {
        self.interactions.node(effect)
    }

    /// The resource interaction of `effect`, an effect of this plan. A copy of
    /// one, as a projected member effect is, has none: its ID names the
    /// original, whose interaction it is not.
    pub(crate) fn interaction_of_effect(
        &self,
        effect: &effinterp_proto::Effect,
    ) -> Option<&'a effinterp_proto::OccurrenceNode> {
        let index = *self.effects.ids.get(&effect.id)?;
        std::ptr::eq(&self.plan.effects[index], effect)
            .then(|| self.interactions.node(index))
            .flatten()
    }

    /// Causal occurrences attributed to the specified execution node.
    pub(crate) fn occurrences_for_execution(
        &self,
        execution: effinterp_proto::ExecutionNodeRef,
    ) -> impl Iterator<Item = &'a effinterp_proto::OccurrenceNode> {
        self.plan.causality.graph.iter().flat_map(move |graph| {
            self.causality
                .executions
                .get(&execution)
                .into_iter()
                .flatten()
                .map(|index| &graph.nodes[*index])
        })
    }

    /// Causal edges whose source is the specified occurrence.
    pub(crate) fn outgoing_edges(
        &self,
        id: &effinterp_proto::OccurrenceId,
    ) -> impl Iterator<Item = &'a effinterp_proto::CausalEdge> {
        self.plan.causality.graph.iter().flat_map(move |graph| {
            self.causality
                .outgoing
                .get(id)
                .into_iter()
                .flatten()
                .map(|index| &graph.edges[*index])
        })
    }

    /// Causal edges whose destination is the specified occurrence.
    pub(crate) fn incoming_edges(
        &self,
        id: &effinterp_proto::OccurrenceId,
    ) -> impl Iterator<Item = &'a effinterp_proto::CausalEdge> {
        self.plan.causality.graph.iter().flat_map(move |graph| {
            self.causality
                .incoming
                .get(id)
                .into_iter()
                .flatten()
                .map(|index| &graph.edges[*index])
        })
    }

    /// The members the host listed of the archive file at `archive`, when it
    /// could read them, and with `zip_only` when it is a ZIP file.
    pub(crate) fn archive_members(
        &self,
        archive: &str,
        zip_only: bool,
    ) -> Option<&'a [nah_proto::observation::ArchiveMember]> {
        observed_archive_members(self.observation, archive, zip_only)
    }

    /// Successful path observation for the path requested by the plan, by
    /// any separator spelling of it.
    pub(crate) fn observed_path(&self, requested: &str) -> Option<&'a PathObservation> {
        match self
            .observed_paths
            .get(self.observed_path_key(requested).as_ref())
        {
            Some(Observed::Ok { value }) => Some(value),
            Some(Observed::Error { .. }) | None => None,
        }
    }

    /// The observation `effect` reads of `requested`: the listing that
    /// follows links for an effect that opens what they lead to, where the
    /// plan asked for one beside the no-follow listing a move reads. Both
    /// describe the host before the plan runs, so an effect the plan orders
    /// after a move of that path keeps the move's listing: what the move
    /// left there is not established.
    pub(crate) fn observed_path_for(
        &self,
        effect: &effinterp_proto::Effect,
        requested: &str,
    ) -> Option<&'a PathObservation> {
        if let Some(Observed::Ok { value }) = self
            .followed_paths
            .get(self.observed_path_key(requested).as_ref())
            && crate::observation_request::opens_through_links(self.plan, effect, &effect.resource)
            && !self
                .plan
                .effects
                .iter()
                .take_while(|earlier| !std::ptr::eq(*earlier, effect))
                .any(|earlier| {
                    earlier.operation.as_str() == "filesystem.move"
                        && crate::observation_request::observation_bound(&earlier.resource)
                            .is_some_and(|(path, _)| {
                                self.observed_path_key(&path) == self.observed_path_key(requested)
                            })
                })
        {
            return Some(value);
        }
        self.observed_path(requested)
    }

    /// The spelling path observations are keyed by on this host.
    fn observed_path_key<'p>(&self, path: &'p str) -> Cow<'p, str> {
        observed_path_key(path, self.authority.platform())
    }

    /// Whether a path the host answered with (`resolved`, `realpath`) is
    /// `path` as a plan or a label spells it.
    fn same_observed_spelling(&self, observed: &AbsolutePath, path: &str) -> bool {
        self.observed_path_key(observed.as_str()) == self.observed_path_key(path)
    }

    /// The listing of `requested` that follows links: the second listing the
    /// plan asked for beside a no-follow one, or else its own observation,
    /// which names a link it went through only if it followed links.
    pub(crate) fn followed_listing(&self, requested: &str) -> Option<&'a PathObservation> {
        match self
            .followed_paths
            .get(self.observed_path_key(requested).as_ref())
        {
            Some(Observed::Ok { value }) => Some(value),
            _ => self.observed_path(requested),
        }
    }

    /// The observation of the entry at `path`, whether the plan asked for
    /// it by that spelling or by one that resolves to it through a directory
    /// link (`/tmp/x` for `/private/tmp/x`).
    pub(crate) fn observed_entry(&self, path: &str) -> Option<&'a PathObservation> {
        self.observed_path(path).or_else(|| {
            self.observed_paths
                .values()
                .find_map(|observed| match observed {
                    Observed::Ok { value }
                        if self.same_observed_spelling(value.resolved(), path) =>
                    {
                        Some(value)
                    }
                    _ => None,
                })
        })
    }

    /// The case rule observed for a path's entry or its canonical spelling.
    pub(crate) fn path_identity(
        &self,
        path: &str,
    ) -> nah_proto::labels::lexical_path::PathIdentity {
        let observed = self
            .observed_entry(path)
            .or_else(|| {
                self.observed_paths
                    .values()
                    .find_map(|observed| match observed {
                        Observed::Ok { value }
                            if value
                                .realpath()
                                .is_some_and(|real| self.same_observed_spelling(real, path)) =>
                        {
                            Some(value)
                        }
                        _ => None,
                    })
            })
            .or_else(|| {
                let bound = nah_proto::action::pattern_bound(path);
                if bound.len() == path.len() {
                    return None;
                }
                let parent = crate::observation_request::parent_directory(bound)?;
                self.observed_entry(parent)
            });
        nah_proto::labels::lexical_path::PathIdentity::new(
            self.authority.platform(),
            observed.and_then(PathObservation::folds_case),
        )
    }

    /// Whether some observation shows a directory at `path`, by the
    /// spelling the plan asked for or by where that spelling resolved.
    pub(crate) fn observed_directory(&self, path: &str) -> bool {
        let key = self.observed_path_key(path);
        self.observed_paths.iter().any(|(requested, observed)| {
            matches!(observed, Observed::Ok { value }
                if (*requested == key
                    || self.same_observed_spelling(value.resolved(), path)
                    || value.realpath().is_some_and(|real| self.same_observed_spelling(real, path)))
                    && (value.kind() == nah_proto::observation::PathKind::Directory
                        || value.target_kind() == Some(nah_proto::observation::PathKind::Directory)))
        })
    }

    /// Whether the exact requested path has an observation error, not merely an absent observation.
    pub(crate) fn path_unavailable(&self, requested: &str) -> bool {
        matches!(
            self.observed_paths
                .get(self.observed_path_key(requested).as_ref()),
            Some(Observed::Error { .. })
        )
    }

    /// Lazily computed annotation for an effect at its original plan index.
    pub(crate) fn annotation(&self, index: usize) -> &EffectAnnotation {
        self.annotations[index].get_or_init(|| self.compute_annotation(&self.plan.effects[index]))
    }

    /// Every plan effect's annotation, in plan order.
    pub(crate) fn annotations(&self) -> Vec<EffectAnnotation> {
        (0..self.plan.effects.len())
            .map(|index| self.annotation(index).clone())
            .collect()
    }

    /// Computes an annotation for a synthetic effect outside the plan effect index.
    pub(crate) fn annotate_synthetic(&self, effect: &effinterp_proto::Effect) -> EffectAnnotation {
        self.compute_annotation(effect)
    }

    fn compute_annotation(&self, effect: &effinterp_proto::Effect) -> EffectAnnotation {
        if !effect.realm.is_host() {
            return EffectAnnotation::default();
        }
        match effect.operation.domain() {
            "filesystem" => {
                let (_, label) = crate::annotate::annotate_path_relation(
                    self.plan,
                    effect,
                    crate::observation_request::observation_bound(&effect.resource)
                        .and_then(|(path, _)| self.observed_path_for(effect, &path)),
                    self.authority.observed_roots(),
                    crate::annotate::PathLabelContext {
                        platform: self.authority.platform(),
                        home: self.authority.home(),
                        critical_paths: self.authority.critical_paths(),
                        view: self,
                    },
                    None,
                );
                EffectAnnotation {
                    path: Some(label),
                    runtime_cli: None,
                }
            }
            "process" if effect.operation.as_str() == "process.exec" => EffectAnnotation {
                path: None,
                runtime_cli: crate::annotate::process_protection::annotate_process_with_authority(
                    self.plan,
                    effect,
                    self.authority.managed_runtimes(),
                ),
            },
            _ => EffectAnnotation::default(),
        }
    }
}

/// The one spelling a path observation is keyed by: separators normalized,
/// case and glob syntax kept (`slash_path_spelling`).
fn observed_path_key(path: &str, platform: Platform) -> Cow<'_, str> {
    nah_proto::labels::lexical_path::slash_path_spelling(path, platform)
}

#[cfg(test)]
mod tests {
    use nah_proto::ctx::{AbsolutePath, Ctx, Platform, SchemaVersion};
    use nah_proto::observation::{
        Observation, ObservationFact, ObservationQuery, ObservationValue, Observed, PathKind,
        PathObservation, SymlinkTraversal,
    };

    /// A Windows host answers the path the plan requested (`C:/Users/me/...`)
    /// with the backslash spelling it resolved to, and a label spells the same
    /// path with backslashes. Every spelling must reach that one answer, by
    /// the requested key and by the resolved path, or a lookup silently finds
    /// nothing.
    #[test]
    fn windows_path_observations_answer_either_separator_spelling() {
        let platform = Platform::Windows;
        let absolute = |path: &str| AbsolutePath::new(platform, path).unwrap();
        let plan = effinterp_engine::Engine::new()
            .analyze(&effinterp_proto::Subject::Source {
                language: "powershell".into(),
                dialect: None,
                source: r"Remove-Item -Recurse C:\Users\me\Desktop".into(),
                cwd: Some(r"C:\work".into()),
                context: Default::default(),
            })
            .unwrap();
        let cwd = ObservationQuery::Cwd {
            key: crate::observation_request::CWD_KEY.into(),
            requested: absolute(r"C:\work"),
        };
        let desktop = ObservationQuery::Path {
            key: "desktop".into(),
            requested: "C:/Users/me/DESKTO~1".into(),
            cwd_key: cwd.key().into(),
            inspect_descendants: false,
            symlink_traversal: SymlinkTraversal::None,
            skip_ignored: false,
        };
        let roots = ObservationQuery::Roots {
            key: "roots".into(),
            cwd_key: cwd.key().into(),
        };
        let facts = vec![
            ObservationFact::new(
                roots,
                ObservationValue::Roots {
                    observed: Observed::Ok { value: vec![] },
                },
            )
            .unwrap(),
            ObservationFact::new(
                cwd,
                ObservationValue::Cwd {
                    observed: Observed::Ok {
                        value: absolute(r"C:\work"),
                    },
                },
            )
            .unwrap(),
            ObservationFact::new(
                desktop,
                ObservationValue::Path {
                    observed: Observed::Ok {
                        value: PathObservation::new(
                            absolute(r"C:\Users\me\Desktop"),
                            None,
                            PathKind::Directory,
                        ),
                    },
                },
            )
            .unwrap(),
        ];
        let observation = Observation::new(SchemaVersion::V1, "windows-spellings", facts).unwrap();
        let ctx = Ctx::new(platform, absolute(r"C:\Users\me"), Default::default()).unwrap();
        let view = super::PlanView::new(&plan, &observation, &ctx, &Default::default());
        for requested in ["C:/Users/me/DESKTO~1", r"C:\Users\me\DESKTO~1"] {
            assert!(
                view.observed_path(requested)
                    .is_some_and(|observed| observed.kind() == PathKind::Directory),
                "{requested}"
            );
        }
        for resolved in ["C:/Users/me/Desktop", r"C:\Users\me\Desktop"] {
            assert!(view.observed_entry(resolved).is_some(), "{resolved}");
            assert!(view.observed_directory(resolved), "{resolved}");
        }
    }
}
