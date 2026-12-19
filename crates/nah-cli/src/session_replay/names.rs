//! The names a call uses, for the facts export's `names`: each host, URL,
//! bucket, package and path its plan's effects name, with the terms of the
//! session record (`session_memory::seen`) that spell it.
//!
//! A destination whose tail is computed, such as
//! `gs://bucket/weights/$(date +%Y%m%d)/`, reaches an effect as a join whose
//! first part the engine already made concrete from the leading literal: the
//! bucket, or a host, the literal fixes. That first part is named, marked
//! `rest_unresolved`; a join whose leading literal stops inside the bucket or
//! host (`gs://example-$(x)/k`) has no concrete first part and names nothing.
//! A transfer model may instead state a concrete endpoint for a remote
//! operand whose path is computed (`scp f "host:dir/$(date +%s)"`), dropping
//! the path; the argv word the effect names by its provenance shows it.
//!
//! A folder a call reads recursively to archive, copy or upload it may hold
//! a link the supplied state shows leading out of it. The command never
//! names the link or where it leads, so each is named apart from the paths
//! it does: `link` and `link_target`, both with every read that meets the
//! link (`links`): the folder, the link, its target and whether that read
//! follows links (`nah_effinterp::links_leading_out`).

use std::collections::{BTreeMap, BTreeSet};

use nah_proto::ctx::Platform;
use nah_proto::effinterp_proto::{
    AttrValue, Effect, EffectId, EffectInteractions, ExecutionNode, ExecutionStream,
    OccurrenceKind, OccurrenceNode, Plan, Port, ProvenanceKind, ResourceExpr, ResourceIdentity,
    ScopeEvidenceKind, Subject, ToolCall,
};
use nah_proto::labels::dependency::{Ecosystem, install_operand};
use nah_proto::labels::lexical_path::same_path;
use nah_proto::labels::lexically_contains;
use nah_proto::observation::{Observation, ObservationQuery, ObservationValue, Observed, PathKind};
use serde::Serialize;
use serde_json::{Value, json};

use crate::session_memory::seen::{
    FirstSeen, Seen, SightingSource, URL_SCHEMES, bucket_term, host_term, package_term, path_terms,
    profile_term, url_term,
};
use crate::supplied_state::ObservationFixture;

use super::file_mutations::supplied_path_is_unchanged;

pub(super) fn export_dependency_lookalikes(
    plan: &Plan,
    cwd: &str,
    observation: &Observation,
    seen: &Seen,
    at: u32,
    facts: &mut Value,
) {
    let no_current_text = BTreeSet::new();
    let matches: Vec<_> = nah_effinterp::dependency_lookalikes(plan, cwd, observation)
        .into_iter()
        .map(|matched| {
            let terms = [package_term(matched.ecosystem, &matched.package)];
            let mut entry = json!({
                "effect": matched.effect,
                "effect_id": plan.effects[matched.effect].id,
                "ecosystem": matched.ecosystem,
                "package": matched.package,
                "known_package": matched.known_package,
                "distance": 1,
            });
            match seen.first_seen(&terms, at, &no_current_text) {
                FirstSeen::Known(_)
                | FirstSeen::Unobserved {
                    observed: Some(_), ..
                } => {
                    entry["no_prior_session_text"] = json!(false);
                }
                FirstSeen::Absent => entry["no_prior_session_text"] = json!(true),
                FirstSeen::Unobserved { observed: None, .. } => {}
            }
            entry
        })
        .collect();
    if !matches.is_empty() {
        facts["dependency_lookalikes"] = json!(matches);
    }
}

pub(super) fn export_link_targets(plan: &Plan, state: &ObservationFixture, facts: &mut Value) {
    let mut outside = Vec::new();
    for (index, effect) in plan.effects.iter().enumerate() {
        if effect.operation.as_str() != "filesystem.create"
            || effect.attributes.get("symlink") != Some(&AttrValue::Bool(true))
        {
            continue;
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: link },
        } = &effect.resource
        else {
            continue;
        };
        // The model names the destination operand of the direct form. If
        // that operand is a directory, ln can instead create a child of it.
        let entry = effect
            .realm
            .is_host()
            .then(|| state.declared_path(link))
            .flatten();
        if entry
            .as_ref()
            .is_some_and(|entry| matches!(entry.kind, PathKind::Directory | PathKind::Symlink))
        {
            continue;
        }
        let direct_entry = entry
            .is_some_and(|entry| matches!(entry.kind, PathKind::Missing | PathKind::File))
            && supplied_path_is_unchanged(plan, index, link, state.platform());
        let Some(target) = plan
            .execution_graph
            .nodes
            .get(effect.execution.0 as usize)
            .and_then(|node| nah_effinterp::resolved_symlink_target(effect, node, direct_entry))
        else {
            continue;
        };
        facts["plan"]["effects"][index]["link_target"] = json!(target);
        if !effect.realm.is_host() {
            continue;
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: target },
        } = target
        else {
            continue;
        };
        let in_project = |path| {
            state
                .project_roots()
                .any(|root| lexically_contains(root, path, state.platform()))
        };
        if state.project_roots().next().is_some() && !in_project(&target) {
            outside.push(
                json!({"effect": index, "effect_id": effect.id, "link_in_project": in_project(link),
                "target_outside_project": true}),
            );
        }
    }
    if !outside.is_empty() {
        facts["call_facts"]["link_targets"] = json!(outside);
    }
}

pub(super) fn export_requested_packages(
    plan: &Plan,
    state: &ObservationFixture,
    observation: Option<&Observation>,
    facts: &mut Value,
) {
    let status = |answer| match answer {
        Some(true) => "observed-yes",
        Some(false) => "observed-no",
        None => "not-observed",
    };
    let mut packages = Vec::new();
    for (index, effect) in plan.effects.iter().enumerate() {
        let directory = plan
            .execution_graph
            .nodes
            .get(effect.execution.0 as usize)
            .and_then(|node| match node.cwd.as_ref()? {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } if effect.realm.is_host() => Some(path),
                _ => None,
            });
        for package in requested_packages(effect) {
            let declared = directory
                .and_then(|cwd| state.package_declared(cwd, package.ecosystem, &package.name));
            let installed = directory.and_then(|cwd| {
                observation?
                    .facts()
                    .iter()
                    .find_map(|fact| match (fact.query(), fact.value()) {
                        (
                            ObservationQuery::InstalledPackages {
                                directory,
                                ecosystem,
                                names,
                                ..
                            },
                            ObservationValue::InstalledPackages {
                                observed: Observed::Ok { value },
                            },
                        ) if package.ecosystem == *ecosystem
                            && names.contains(&package.name)
                            && same_path(cwd, directory.as_str(), state.platform()) =>
                        {
                            Some(value.contains_key(&package.name))
                        }
                        _ => None,
                    })
            });
            packages.push(
                json!({"effect": index, "effect_id": effect.id, "ecosystem": package.ecosystem, "package": package.name,
                "declared": status(declared), "installed": status(installed)}),
            );
        }
    }
    if !packages.is_empty() {
        facts["requested_packages"] = json!(packages);
    }
}

fn requested_packages(
    effect: &Effect,
) -> impl Iterator<Item = nah_proto::labels::dependency::Requirement> {
    let metadata = match (
        effect.attributes.get("package_ecosystem"),
        effect.attributes.get("requested_packages"),
    ) {
        (Some(AttrValue::String(ecosystem)), Some(AttrValue::List(operands))) => {
            Ecosystem::from_attribute(ecosystem).map(|ecosystem| (ecosystem, operands))
        }
        _ => None,
    };
    metadata.into_iter().flat_map(|(ecosystem, operands)| {
        operands.iter().filter_map(move |operand| match operand {
            AttrValue::String(operand) => install_operand(ecosystem, operand),
            _ => None,
        })
    })
}

/// One name a call uses, and where the session first saw it.
#[derive(Serialize)]
pub(super) struct Name {
    /// `host`, `url`, `bucket`, `package`, `path`, `link` or `link_target`.
    pub(super) kind: &'static str,
    pub(super) name: String,
    /// Some effect names this only as the first part of a resource whose
    /// rest Nah could not resolve, so the name is not the whole destination.
    pub(super) rest_unresolved: bool,
    /// The terms any of which is a sighting: a path's spellings from each
    /// folder above it, anything else its one term.
    #[serde(skip)]
    pub(super) terms: Vec<String>,
    pub(super) first_seen: Option<FirstSeen>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) first_seen_producer: Option<Producer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    no_user_prompt: Option<bool>,
    /// For a `link` or `link_target`, each distinct reading of the link: one
    /// per folder, target and follow mode the call's reads meet it with.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) links: Vec<Link>,
}

impl Name {
    pub(super) fn finish(&mut self, seen: &Seen) {
        if matches!(self.kind, "host" | "url" | "bucket" | "package") {
            self.no_user_prompt = seen.no_user_prompt(&self.terms);
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct Producer {
    event: u32,
    #[serde(flatten)]
    kind: ProducerKind,
}

#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ProducerKind {
    Listing {
        lists: &'static str,
        program: &'static str,
        #[serde(flatten)]
        profile: Option<Profile>,
    },
    FileRead {
        path: String,
    },
}

#[derive(Clone, Serialize)]
struct Profile {
    profile: String,
    default_profile: bool,
    profile_source: &'static str,
}

impl Profile {
    fn new(profile: &str, profile_source: &'static str) -> Self {
        Self {
            profile: profile.into(),
            default_profile: profile == "default",
            profile_source,
        }
    }
}

pub(super) fn first_seen_producer(
    first_seen: FirstSeen,
    terms: &[String],
    seen: &Seen,
    producers: &BTreeMap<u32, Producer>,
) -> Option<Producer> {
    let FirstSeen::Known(sighting) = first_seen else {
        return None;
    };
    if sighting.source != SightingSource::ToolOutput || !seen.output_spells(sighting.event, terms) {
        return None;
    }
    producers.get(&sighting.event).cloned()
}

/// Describe the source of a result from a native read or a single program.
pub(super) fn producer(plan: &Plan, state: &ObservationFixture, event: u32) -> Option<Producer> {
    let file_read = |path: &String| Producer {
        event,
        kind: ProducerKind::FileRead { path: path.clone() },
    };
    if matches!(
        plan.subject,
        Subject::ToolCall {
            call: ToolCall::FileRead(_),
            ..
        }
    ) && let [
        Effect {
            resource:
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                },
            ..
        },
    ] = plan.effects.as_slice()
    {
        return Some(file_read(path));
    }
    let mut runs = plan
        .effects
        .iter()
        .filter(|effect| effect.operation.as_str() == "process.exec");
    let run = runs.next();
    if runs.next().is_some() {
        return None;
    }
    if let Some(run) = run {
        let node = plan.execution_graph.nodes.get(run.execution.0 as usize)?;
        if let Subject::Shell { source, .. } = &plan.subject {
            // A shell builtin can also print without a process effect.
            let span = node.source_span.as_ref()?;
            if !source.get(..span.start as usize)?.trim().is_empty()
                || !source.get(span.end as usize..)?.trim().is_empty()
            {
                return None;
            }
        }
        if node
            .streams
            .stdout
            .as_ref()
            .is_some_and(|output| output.node.0 == 0 && output.stream == ExecutionStream::Stdout)
            && let Some(kind) = listing(node, state)
        {
            return Some(Producer { event, kind });
        }
    }

    let graph = plan.causality.graph.as_ref()?;
    let stdout = |node: &&OccurrenceNode| {
        matches!(node.occurrence, OccurrenceKind::Port { port: Port::Stdout })
    };
    let root = graph
        .nodes
        .iter()
        .find(|node| stdout(node) && node.execution.is_some_and(|run| run.0 == 0))?;
    let stdout = graph
        .nodes
        .iter()
        .filter(stdout)
        .find(|node| {
            run.is_some_and(|run| node.execution == Some(run.execution))
                && graph
                    .edges
                    .iter()
                    .any(|edge| edge.from == node.id && edge.to == root.id)
        })
        .unwrap_or(root);
    let inputs: BTreeSet<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.to == stdout.id)
        .map(|edge| &edge.from)
        .collect();
    let mut paths = graph
        .nodes
        .iter()
        .filter_map(|node| match &node.occurrence {
            OccurrenceKind::ResourceInteraction {
                operation,
                resource:
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    },
                ..
            } if operation.as_str() == "filesystem.read" && inputs.contains(&node.id) => Some(path),
            _ => None,
        });
    let path = paths.next()?;
    paths.all(|other| other == path).then(|| file_read(path))
}

fn listing(node: &ExecutionNode, state: &ObservationFixture) -> Option<ProducerKind> {
    let mut words = node
        .argv
        .iter()
        .map(|word| match word {
            ResourceExpr::Literal { value } => Some(value.as_str()),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let program = words.first_mut()?;
    *program = program.rsplit(['/', '\\']).next()?;
    let (lists, program, profile) = match words.as_slice() {
        ["aws", args @ ..] => ("bucket", "aws", aws_bucket_listing(args, node, state)?),
        ["gsutil", "ls"] => ("bucket", "gsutil", None),
        ["pip", "list" | "freeze"] => ("package", "pip", None),
        ["pip3", "list" | "freeze"] => ("package", "pip3", None),
        ["npm", "list" | "ls"] => ("package", "npm", None),
        _ => return None,
    };
    Some(ProducerKind::Listing {
        lists,
        program,
        profile,
    })
}

/// A bucket listing has no operand after the two subcommands. Global
/// options can appear on either side and their values are not operands.
fn aws_bucket_listing(
    args: &[&str],
    node: &ExecutionNode,
    state: &ObservationFixture,
) -> Option<Option<Profile>> {
    let mut args = args.iter().copied();
    let mut operands = ["s3", "ls"].into_iter();
    let mut profile = None;
    while let Some(word) = args.next() {
        let (flag, attached) = word
            .split_once('=')
            .map_or((word, None), |(flag, value)| (flag, Some(value)));
        match flag {
            "--profile"
            | "--region"
            | "--endpoint-url"
            | "--output"
            | "--query"
            | "--cli-read-timeout"
            | "--cli-connect-timeout"
            | "--color"
            | "--ca-bundle"
            | "--cli-binary-format" => {
                let value =
                    attached.or_else(|| args.next().filter(|value| !value.starts_with('-')))?;
                if flag == "--profile"
                    && (value.is_empty()
                        || profile.replace(value).is_some_and(|prior| prior != value))
                {
                    return None;
                }
            }
            "--debug"
            | "--no-verify-ssl"
            | "--no-paginate"
            | "--no-sign-request"
            | "--no-cli-pager"
            | "--cli-auto-prompt"
            | "--no-cli-auto-prompt"
                if attached.is_none() => {}
            _ if !word.starts_with('-') && operands.next() == Some(word) => {}
            _ => return None,
        }
    }
    operands.next().is_none().then(|| match profile {
        Some(profile) => Some(Profile::new(profile, "option")),
        None => aws_environment_profile(node, state),
    })
}

fn aws_environment_profile(node: &ExecutionNode, state: &ObservationFixture) -> Option<Profile> {
    for name in ["AWS_DEFAULT_PROFILE", "AWS_PROFILE"] {
        let value = match node.environment.get(name) {
            Some(Some(ResourceExpr::Literal { value })) => Some(value.as_str()),
            Some(Some(_)) => return None,
            Some(None) => None,
            None if node.realm.is_host() => state.declared_env(name)?,
            None => return None,
        };
        if let Some(value) = value {
            return (!value.is_empty()).then(|| Profile::new(value, "environment"));
        }
    }
    Some(Profile::new("default", "implicit_default"))
}

#[derive(Serialize)]
pub(super) struct CloudProfile {
    effect: EffectId,
    effect_index: usize,
    #[serde(flatten)]
    profile: Profile,
    first_seen: FirstSeen,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_seen_producer: Option<Producer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    no_user_prompt: Option<bool>,
}

impl CloudProfile {
    pub(super) fn finish(&mut self, seen: &Seen) {
        self.no_user_prompt = seen.no_user_prompt(&[profile_term(&self.profile.profile)]);
    }
}

pub(super) fn cloud_profiles(
    plan: &Plan,
    state: &ObservationFixture,
    at: u32,
    seen: &Seen,
    this_call: &BTreeSet<u64>,
    producers: &BTreeMap<u32, Producer>,
) -> Vec<CloudProfile> {
    plan.effects
        .iter()
        .enumerate()
        .filter_map(|(effect_index, effect)| {
            if !effect.operation.as_str().starts_with("cloud.") {
                return None;
            }
            let resource = match &effect.resource {
                ResourceExpr::Join { parts } => parts.first()?,
                resource => resource,
            };
            let ResourceExpr::Concrete {
                identity:
                    identity @ (ResourceIdentity::ObjectStore {
                        provider: Some(provider),
                        ..
                    }
                    | ResourceIdentity::CloudResource {
                        provider: Some(provider),
                        ..
                    }),
            } = resource
            else {
                return None;
            };
            let mut profiles = identity
                .scope()?
                .access
                .iter()
                .filter(|item| item.kind == ScopeEvidenceKind::Profile);
            let profile = match (profiles.next(), profiles.next()) {
                (Some(item), None) => match &item.value {
                    ResourceExpr::Literal { value } => Profile::new(value, "option"),
                    _ => return None,
                },
                (None, None) if provider == "aws" => {
                    let graph = &plan.execution_graph;
                    // A wrapper may clear or replace the entry environment.
                    if effect.execution != graph.entry
                        && !graph
                            .edges
                            .iter()
                            .any(|edge| edge.from == graph.entry && edge.to == effect.execution)
                    {
                        return None;
                    }
                    let node = graph.nodes.get(effect.execution.0 as usize)?;
                    let Some(ResourceExpr::Literal { value }) = node.argv.first() else {
                        return None;
                    };
                    if value.rsplit(['/', '\\']).next() != Some("aws") {
                        return None;
                    }
                    aws_environment_profile(node, state)?
                }
                _ => return None,
            };
            let terms = [profile_term(&profile.profile)];
            let first_seen = seen.first_seen(&terms, at, this_call);
            Some(CloudProfile {
                effect: effect.id.clone(),
                effect_index,
                profile,
                first_seen,
                first_seen_producer: first_seen_producer(first_seen, &terms, seen, producers),
                no_user_prompt: None,
            })
        })
        .collect()
}

/// A link inside a folder a call reads recursively that leads out of it.
#[derive(Clone, PartialEq, Serialize)]
pub(super) struct Link {
    folder: String,
    link: String,
    leads_to: String,
    /// The read follows links; otherwise it keeps the link as a link.
    follows_links: bool,
}

#[derive(Serialize)]
pub(super) struct ObjectStoreTarget<'a> {
    effect: &'a EffectId,
    effect_index: usize,
    operation: &'a str,
    bucket: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_computed: Option<bool>,
}

pub(super) fn object_store_targets(plan: &Plan) -> Vec<ObjectStoreTarget<'_>> {
    plan.effects
        .iter()
        .enumerate()
        .filter_map(|(effect_index, effect)| {
            let operation = effect.operation.as_str();
            if !operation.starts_with("cloud.object.") {
                return None;
            }
            let (head, tail) = match &effect.resource {
                ResourceExpr::Join { parts } => parts.split_first()?,
                resource => (resource, &[][..]),
            };
            let ResourceExpr::Concrete {
                identity: ResourceIdentity::ObjectStore { bucket, key, .. },
            } = head
            else {
                return None;
            };
            let computed = tail
                .iter()
                .any(|part| !matches!(part, ResourceExpr::Literal { .. }))
                || matches!(
                    effect.attributes.get("key_computed"),
                    Some(AttrValue::Bool(true))
                );
            Some(ObjectStoreTarget {
                effect: &effect.id,
                effect_index,
                operation,
                bucket,
                key_computed: (computed || key.is_some()).then_some(computed),
            })
        })
        .collect()
}

/// The names `plan` uses, each once, in the order its effects name them; a
/// path below `home` may be spelled from it. A program's own executable is
/// not a name the call uses. `listing` answers for the links below a folder.
pub(super) fn names(
    plan: &Plan,
    home: &str,
    listing: &nah_effinterp::FolderLinks,
    platform: Platform,
) -> Vec<Name> {
    let mut names: Vec<Name> = Vec::new();
    let mut add = |kind: &'static str,
                   name: &str,
                   terms: Vec<String>,
                   rest_unresolved: bool,
                   link: Option<&Link>| match names
        .iter_mut()
        .find(|known| known.kind == kind && known.name == name)
    {
        Some(known) => {
            known.rest_unresolved |= rest_unresolved;
            if let Some(link) = link.filter(|link| !known.links.contains(link)) {
                known.links.push(link.clone());
            }
        }
        None => names.push(Name {
            kind,
            name: name.to_owned(),
            rest_unresolved,
            terms,
            first_seen: None,
            first_seen_producer: None,
            no_user_prompt: None,
            links: link.into_iter().cloned().collect(),
        }),
    };
    let interactions = EffectInteractions::of_plan(plan);
    for (effect_index, effect) in plan.effects.iter().enumerate() {
        let computed = computed_argument(plan, effect);
        match &effect.resource {
            ResourceExpr::Join { parts } => match parts.first() {
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::NetworkEndpoint { host, .. },
                }) => add("host", host, vec![host_term(host)], true, None),
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::ObjectStore { bucket, .. },
                }) => add("bucket", bucket, vec![bucket_term(bucket)], true, None),
                _ => {}
            },
            ResourceExpr::Concrete {
                identity:
                    ResourceIdentity::NetworkEndpoint {
                        host,
                        scheme,
                        port,
                        path,
                    },
            } => {
                add("host", host, vec![host_term(host)], computed, None);
                if let Some(scheme) = scheme
                    .as_deref()
                    .filter(|scheme| URL_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str()))
                {
                    let port = port.map(|port| port.to_string());
                    let path = path.as_deref().unwrap_or("/");
                    let term = url_term(scheme, host, port.as_deref(), path);
                    let url = term.strip_prefix("U:").unwrap_or(&term).to_owned();
                    add("url", &url, vec![term], computed, None);
                }
            }
            ResourceExpr::Concrete {
                identity: ResourceIdentity::ObjectStore { bucket, .. },
            } => add("bucket", bucket, vec![bucket_term(bucket)], computed, None),
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } if effect.operation.as_str() != "process.exec" => {
                add("path", path, path_terms(path, home), false, None);
            }
            _ => {}
        }
        for out in
            nah_effinterp::links_leading_out(plan, &interactions, effect_index, listing, platform)
        {
            let link = Link {
                folder: out.folder,
                link: out.link,
                leads_to: out.leads_to,
                follows_links: out.follows_links,
            };
            for (kind, name) in [("link", &link.link), ("link_target", &link.leads_to)] {
                add(kind, name, path_terms(name, home), false, Some(&link));
            }
        }
        for requirement in requested_packages(effect) {
            add(
                "package",
                &requirement.name,
                vec![package_term(requirement.ecosystem, &requirement.name)],
                false,
                None,
            );
        }
    }
    names
}

/// Whether an argv word `effect` names by its provenance is computed: a word
/// of the one program its execution runs that is not wholly literal.
fn computed_argument(plan: &Plan, effect: &Effect) -> bool {
    let mut runs = plan.effects.iter().filter(|run| {
        run.execution == effect.execution && run.operation.as_str() == "process.exec"
    });
    let (
        Some(Effect {
            resource:
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::Process { argv, .. },
                },
            ..
        }),
        None,
    ) = (runs.next(), runs.next())
    else {
        return false;
    };
    effect.provenance.iter().any(|reference| {
        // An argument's index counts the program's name, which `argv` leaves out.
        matches!(
            plan.provenance.get(reference.0 as usize).map(|node| &node.kind),
            Some(ProvenanceKind::Argument { index })
                if (*index as usize).checked_sub(1).and_then(|index| argv.get(index))
                    .is_some_and(|word| !matches!(word, ResourceExpr::Literal { .. }))
        )
    })
}

/// Name sightings include tool input and output object keys and numbers as JSON spells them.
pub(super) fn name_sighting_strings(value: &Value) -> Vec<std::borrow::Cow<'_, str>> {
    match value {
        Value::String(text) => vec![text.into()],
        Value::Number(number) => vec![number.to_string().into()],
        Value::Array(items) => items.iter().flat_map(name_sighting_strings).collect(),
        Value::Object(map) => map
            .iter()
            .flat_map(|(key, value)| {
                std::iter::once(key.into()).chain(name_sighting_strings(value))
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests;
