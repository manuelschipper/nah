use std::collections::BTreeMap;

use effinterp_proto::{
    ObservationOutcome, ObservationQuery, PathKind, ProvenanceKind, ProvenanceRef, ResourceExpr,
    ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::opaque_source_with_provenance;
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::{SourceCandidate, SourceSearchObservation, Transition, word_resource};
use crate::word::Word;
use crate::{SourceNamespace, SourcePurpose, SourceRefusal, UnavailableReason};

use super::launchd_property_list::{LaunchdJob, launchd_job};
use super::scheduled_job_source;

/// `launchctl load` and `bootstrap` hand each property list to launchd, which
/// runs the program it names now (`RunAtLoad`) or later. The promoted
/// `launchctl` document reads the lists and enables their jobs; this wrapper
/// adds the launch each list states, so what the job runs is judged as that
/// program.
pub(in crate::models) fn with_launchd_programs(
    owner: Box<dyn CommandModel>,
) -> Box<dyn CommandModel> {
    Box::new(LaunchdPrograms { owner })
}

struct LaunchdPrograms {
    owner: Box<dyn CommandModel>,
}

impl CommandModel for LaunchdPrograms {
    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        self.owner.causal_bindings(argv)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let start = builder.effects_len();
        self.owner.apply(builder, ctx, model_node);
        let load = self.owner.matches_subcommand(ctx.argv, "load");
        if !load && !self.owner.matches_subcommand(ctx.argv, "bootstrap") {
            return;
        }
        let operands = (start..builder.effects_len())
            .filter(|&index| builder.effect_operation(index) == Some("filesystem.read"))
            .map(|index| match builder.effect_resource(index) {
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                }) => Some(path.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if load {
            load_launchd_jobs(builder, ctx, model_node, operands);
            return;
        }
        for list in operands.into_iter().flatten() {
            match ctx.nest.observe_source_search(
                builder,
                &[(SourceNamespace::Host, list.clone())],
                SourcePurpose::InvocationInput,
            ) {
                SourceSearchObservation::Found { bytes, .. } => {
                    if let Some((job, source)) =
                        decode_launchd_job(builder, model_node, &list, &bytes)
                    {
                        run_launchd_job(builder, ctx, model_node, job, source);
                    }
                }
                SourceSearchObservation::Refused(refusal) => {
                    launchd_source_refusal(builder, model_node, refusal)
                }
                SourceSearchObservation::Missing | SourceSearchObservation::ResolverUnavailable => {
                }
            }
        }
    }
}

fn load_launchd_jobs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    operands: Vec<Option<String>>,
) {
    let force = scan(
        ctx.argv,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: &[],
            known_flags: &["-w", "-F"],
        },
    )
    .has(&["-F"]);
    let unmodeled_before = builder.budget().unmodeled_steps();
    let mut jobs = Vec::new();
    // launchctl loads all selected jobs before any of them can start.
    for operand in operands {
        let Some(path) = operand.filter(|_| builder.is_host_realm()) else {
            launchd_gap(builder, model_node, "launchd load operand is unresolved");
            continue;
        };
        let source = ctx.nest.resolve_source_candidate(
            builder,
            &path,
            SourceNamespace::Host,
            SourcePurpose::InvocationInput,
        );
        match source {
            SourceCandidate::Source(bytes)
            | SourceCandidate::Written {
                bytes,
                conditional: false,
                ..
            } => {
                jobs.extend(decode_launchd_job(builder, model_node, &path, &bytes));
            }
            SourceCandidate::Refused(SourceRefusal::Unavailable(
                UnavailableReason::NotAFile | UnavailableReason::Escapes,
            )) => {
                let entries = launchd_directory_entries(builder, model_node, &path, force);
                for (entry, kind, listing) in entries {
                    match ctx.nest.resolve_source_candidate(
                        builder,
                        &entry,
                        SourceNamespace::Host,
                        SourcePurpose::InvocationInput,
                    ) {
                        SourceCandidate::Source(bytes)
                        | SourceCandidate::Written {
                            bytes,
                            conditional: false,
                            ..
                        } => {
                            builder.effect(effinterp_proto::Effect {
                                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                                id: Default::default(),
                                operation: effinterp_proto::Operation::new("filesystem.read"),
                                resource: ResourceExpr::Concrete {
                                    identity: ResourceIdentity::FsPath {
                                        path: entry.clone(),
                                    },
                                },
                                attributes: Default::default(),
                                modality: effinterp_proto::Modality::May,
                                realm: effinterp_proto::ExecutionRealm::Host,
                                condition: None,
                                execution: effinterp_proto::ExecutionNodeRef(0),
                                provenance: vec![model_node, listing],
                            });
                            jobs.extend(decode_launchd_job(builder, listing, &entry, &bytes));
                        }
                        SourceCandidate::Refused(SourceRefusal::Unavailable(
                            UnavailableReason::NotAFile,
                        )) if kind == PathKind::Symlink => {}
                        other => report_launchd_source_gap(builder, listing, other),
                    }
                }
            }
            SourceCandidate::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing)) => {
                if let Some(refusal) = builder
                    .budget()
                    .initial_listing_refusal(&path, unmodeled_before)
                {
                    launchd_gap(
                        builder,
                        model_node,
                        &format!(
                            "launchd load directory selection is unavailable: {}",
                            refusal.code()
                        ),
                    );
                }
            }
            other => report_launchd_source_gap(builder, model_node, other),
        }
    }
    for (job, source) in jobs {
        run_launchd_job(builder, ctx, model_node, job, source);
    }
}

fn launchd_directory_entries(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    path: &str,
    force: bool,
) -> Vec<(String, PathKind, ProvenanceRef)> {
    let budget = builder.budget();
    let query = ObservationQuery::Listing {
        path: path.into(),
        depth: Some(1),
    };
    if !effinterp_proto::valid_observation_query(&query) {
        launchd_gap(
            builder,
            model_node,
            "launchd load directory path cannot be observed",
        );
        return Vec::new();
    }
    // The jobs a step Nah could not model may have added are its own gap;
    // those the directory held before it are still loaded.
    let outcome = budget.observe_listing_before_unread_steps(path, Some(1));
    let observation = builder.node(
        ProvenanceKind::HostObservation {
            query,
            outcome: outcome.clone(),
        },
        &[model_node],
    );
    let ObservationOutcome::Listing(listing) = outcome else {
        let detail = match outcome {
            ObservationOutcome::Refused(refusal) => format!(
                "launchd load directory listing is unavailable: {}",
                refusal.code()
            ),
            _ => unreachable!("listing query can only return a listing or refusal"),
        };
        launchd_gap(builder, observation, &detail);
        return Vec::new();
    };
    listing
        .entries
        .into_iter()
        .filter(|entry| {
            matches!(entry.kind, PathKind::File | PathKind::Symlink)
                && !entry.path.starts_with('.')
                && (force
                    || entry
                        .path
                        .rsplit_once('.')
                        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("plist")))
        })
        .map(|entry| {
            (
                format!("{}/{}", path.trim_end_matches('/'), entry.path),
                entry.kind,
                observation,
            )
        })
        .collect()
}

fn report_launchd_source_gap(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    source: SourceCandidate,
) {
    match source {
        SourceCandidate::Written {
            conditional: true, ..
        } => launchd_source_refusal(
            builder,
            node,
            SourceRefusal::Unavailable(UnavailableReason::Ambiguous),
        ),
        SourceCandidate::Refused(refusal) => launchd_source_refusal(builder, node, refusal),
        SourceCandidate::ResolverUnavailable => launchd_gap(
            builder,
            node,
            "launchd property list resolver is unavailable",
        ),
        SourceCandidate::Source(_)
        | SourceCandidate::Written {
            conditional: false, ..
        } => {
            unreachable!("source bytes already handled")
        }
    }
}

fn launchd_source_refusal(builder: &mut PlanBuilder, node: ProvenanceRef, refusal: SourceRefusal) {
    if let Some(detail) = crate::models::source_refusal_detail(
        builder,
        refusal,
        "launchd property list is unavailable",
    ) {
        launchd_gap(builder, node, &detail);
    }
}

fn launchd_gap(builder: &mut PlanBuilder, node: ProvenanceRef, detail: &str) {
    const DOMAINS: &[&str] = &["environment", "filesystem", "network", "process", "system"];
    opaque_source_with_provenance(builder, &[node], DOMAINS, detail);
}

fn decode_launchd_job(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    path: &str,
    bytes: &[u8],
) -> Option<(LaunchdJob, ProvenanceRef)> {
    let source = scheduled_job_source(builder, node, path, bytes);
    let Some(job) = launchd_job(bytes) else {
        launchd_gap(
            builder,
            source,
            "launchd property list is outside the modeled grammar",
        );
        return None;
    };
    Some((job, source))
}

fn run_launchd_job(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    job: LaunchdJob,
    source: ProvenanceRef,
) {
    // launchd runs the job in `/`, or its WorkingDirectory, on its own
    // environment, with stdin from /dev/null by default.
    let cwd = job
        .working_directory
        .filter(|directory| directory.starts_with('/'))
        .unwrap_or_else(|| "/".to_string());
    let words = job.argv.into_iter().map(Word::literal).collect::<Vec<_>>();
    let mut environment_nodes = job
        .environment
        .keys()
        .map(|name| (name.clone(), source))
        .collect::<BTreeMap<_, _>>();
    let mut environment = job
        .environment
        .into_iter()
        .map(|(name, value)| (name, Some(ResourceExpr::Literal { value })))
        .collect::<BTreeMap<_, _>>();
    environment
        .entry("PATH".into())
        .or_insert_with(|| Some(crate::exec::host_configured_search_path()));
    // launchd supplies the account's HOME if the job doesn't set one.
    if builder.is_host_realm()
        && let Some(home) = ctx.nest.account_home()
        && let std::collections::btree_map::Entry::Vacant(entry) = environment.entry("HOME".into())
    {
        entry.insert(Some(ResourceExpr::Literal { value: home.into() }));
        let node = builder.node(
            ProvenanceKind::HostContext {
                name: "HOME".into(),
            },
            &[],
        );
        environment_nodes.insert("HOME".into(), node);
    }
    ctx.nest.nest(
        builder,
        Transition::exec(words.iter().map(word_resource).collect(), words)
            .exec_cwd(Some(&cwd))
            .cwd(
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: cwd.clone() },
                }),
                None,
            )
            .runtime_cwd(Some(&cwd))
            .kind(effinterp_proto::ExecutionEdgeKind::ToolModel)
            // launchd looks up a bare job executable on its standard path.
            // The job's PATH applies to programs the job itself runs.
            .command_search_path(crate::exec::host_configured_search_path())
            .independent_environment()
            .environment(environment, environment_nodes, Default::default()),
        &[model_node, source],
        ctx.depth,
    );
}
