//! What one call's plan says it reads, writes, runs, fetches and stages, for
//! the session rules and the ledger.
//! `CallFacts::of` composes the projections in plan and launch order.

mod background_launch;
mod file_content;
mod file_read_selection;
mod git_staging;
mod mode_changes_before_create;
mod program_execution;
mod remote_pushes;
mod scheduled_launches;
mod secret_sources;
mod shell_diagnostics;

use nah_proto::effect_annotation::EffectAnnotation;
use nah_proto::effinterp_proto::{AttrValue, Plan, ResourceExpr, ResourceIdentity};
use serde::Serialize;

use super::flow::{Flow, PlanFlow};
use super::world::World;
use background_launch::leaves_running;
pub(super) use file_content::FileContentTouch;
use file_content::{CallFileContent, OpaqueFileWrite, WrittenFile};
use file_read_selection::file_read_selection;
pub(super) use file_read_selection::{FileReadScope, FileReadSelection};
pub(super) use git_staging::GitStaging;
use git_staging::project_git_staging;
use program_execution::ProgramContent;
pub(super) use remote_pushes::{PushTarget, RemotePush, RepointedRemote};
use remote_pushes::{remote_push, repointed_remote};
use secret_sources::reads_secret_file;

const MAX_BLOCK_RESOURCES: usize = 8;
const MAX_SELECTED_PATHS: usize = 16;
const MIN_SECRET_VALUE_BYTES: usize = 8;

#[derive(Default, Serialize)]
pub(crate) struct CallFacts {
    pub(super) tool: String,
    pub(super) writes: Vec<WrittenFile>,
    pub(super) opaque: Vec<OpaqueFileWrite>,
    /// Every concrete filesystem effect, with its content view.
    pub(super) touches: Vec<FileContentTouch>,
    /// Content reads of a whole folder or glob.
    pub(super) selections: Vec<FileReadSelection>,
    pub(super) programs: Vec<ProgramContent>,
    /// Paths a launch or an installed entry will run, as `(path, via,
    /// scheduled)`: the program, scheduler or job that runs it, and whether
    /// it is a crontab or launch agent entry, which runs outside any session.
    pub(super) launches: Vec<(String, String, bool)>,
    pub(super) runs_code: bool,
    /// Effects that read secret material.
    pub(super) secret_sources: Vec<usize>,
    /// The values of credential variables the call reads, which a stated
    /// write that contains them copies. Exported as their count alone.
    #[serde(serialize_with = "count")]
    pub(super) secret_values: Vec<String>,
    /// Every write to a concrete path, by effect.
    pub(super) write_effects: Vec<(usize, String)>,
    pub(super) downloads: Vec<usize>,
    /// Network responses, decodes and unpacks: effects besides `downloads`
    /// whose bytes no one has read.
    pub(super) unseen: Vec<usize>,
    /// Folders a clone writes.
    pub(super) clones: Vec<String>,
    /// Archives the call reads and the folder it extracts them into. An
    /// archive named by a glob (`dpkg-deb -x curl_*.deb`) is that glob.
    pub(super) extractions: Vec<(String, String)>,
    /// Writes of a download whose file name the server completes within a
    /// pattern the command fixes (`apt-get download`'s `NAME_*_*.deb`), by
    /// effect, each as the pattern's paths: its folder joined to each
    /// name glob.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) patterned_downloads: Vec<(usize, Vec<String>)>,
    pub(super) staging: Vec<GitStaging>,
    /// Remotes the call points at another repository.
    pub(super) repointed: Vec<RepointedRemote>,
    /// The pushes the call makes to a remote or URL the engine read.
    pub(super) pushes: Vec<RemotePush>,
    /// Folders a build or install tool works on, by its cwd and arguments.
    pub(super) builds: Vec<String>,
    pub(super) sends: bool,
    /// The call may leave a launch running after it returns.
    pub(super) background: bool,
    #[serde(skip)]
    pub(super) flow: Option<Flow>,
    /// Paths, hosts, variables, credential stores and patterns the call
    /// touches, for the block record.
    pub(super) resources: Vec<String>,
}

fn count<S: serde::Serializer>(values: &[String], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(values.len() as u64)
}

impl CallFacts {
    /// State which reads supply each write's or upload's content in replay.
    pub(crate) fn export_content_sources(plan: &Plan, export: &mut serde_json::Value) {
        let sources = Flow::read_sources(plan);
        if !sources.is_empty() {
            export["content_sources"] = serde_json::Value::Array(
                sources
                    .into_iter()
                    .map(|(effect, reads)| {
                        serde_json::json!({
                            "effect": effect, "effect_id": plan.effects[effect].id, "reads": reads
                        })
                    })
                    .collect(),
            );
        }
    }

    pub(super) fn of_analyses<'a>(
        tool: &str,
        input: &serde_json::Value,
        analyses: impl IntoIterator<Item = (&'a Plan, &'a [EffectAnnotation])>,
        world: &dyn World,
    ) -> Self {
        let mut facts = CallFacts {
            tool: tool.to_owned(),
            background: input
                .get("run_in_background")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                || input
                    .get("command")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(leaves_running),
            ..Self::default()
        };
        let mut effect_offset = 0usize;
        let mut plan_flows = Vec::new();
        for (plan_index, (plan, annotations)) in analyses.into_iter().enumerate() {
            let touch_start = facts.touches.len();
            facts.add_plan(plan, annotations, plan_index, effect_offset, world);
            let plan_flow = PlanFlow::of(plan, effect_offset);
            facts.add_program_reads(plan, &plan_flow, effect_offset, touch_start, world);
            facts.add_archive_extractions(plan, &plan_flow, world);
            plan_flows.push(plan_flow);
            effect_offset += plan.effects.len();
        }
        if !plan_flows.is_empty() {
            facts.flow = Some(Flow::from_plans(plan_flows));
        }
        facts
    }

    fn add_plan(
        &mut self,
        plan: &Plan,
        annotations: &[EffectAnnotation],
        plan_index: usize,
        effect_offset: usize,
        world: &dyn World,
    ) {
        let mut file_content = CallFileContent::default();
        let writes_start = self.writes.len();
        let write_effects_start = self.write_effects.len();
        let opaque_start = self.opaque.len();
        for (index, effect) in plan.effects.iter().enumerate() {
            let global_index = effect_offset + index;
            let operation = effect.operation.as_str();
            let path = concrete_path(&effect.resource).map(|path| world.canonical(path));
            if let Some(path) = &path
                && !self.resources.contains(path)
                && self.resources.len() < MAX_BLOCK_RESOURCES
                && operation != "process.exec"
            {
                self.resources.push(path.clone());
            }
            if let Some(name) = resource_name(&effect.resource, world)
                && self.resources.len() < MAX_BLOCK_RESOURCES
                && !self.resources.contains(&name)
            {
                self.resources.push(name);
            }
            if operation.starts_with("filesystem.")
                && let Some(path) = &path
            {
                self.touches.push(file_content.file_content_touch(
                    global_index,
                    operation,
                    path.clone(),
                ));
            }
            match operation {
                // A native patch tool that adds a file, as Codex's
                // `apply_patch` does, states its content on the create.
                "filesystem.write" | "filesystem.create"
                    if operation == "filesystem.write"
                        || self.tool == "apply_patch"
                            && effect.attributes.contains_key("written_content") =>
                {
                    match path {
                        Some(path) => file_content.record_file_write(
                            self,
                            index,
                            effect_offset,
                            effect,
                            path,
                            world,
                        ),
                        None => self.record_patterned_download(global_index, effect, world),
                    }
                }
                "filesystem.move" => {}
                "process.code_execution" => self.runs_code = true,
                "network.listen" => {}
                "network.download" => {
                    self.downloads.push(global_index);
                    self.sends = true;
                }
                "network.request" => {
                    self.unseen.push(global_index);
                    self.sends = true;
                }
                "process.stream_transform"
                    if matches!(
                        effect.attributes.get("transform"),
                        Some(AttrValue::String(transform)) if transform == "decode" || transform == "extract"
                    ) =>
                {
                    self.unseen.push(global_index);
                }
                _ if operation.starts_with("network.") => self.sends = true,
                _ if operation.starts_with("credential.read") => {
                    self.secret_sources.push(global_index);
                }
                "environment.read" => {
                    self.record_secret_environment_read(global_index, effect, world);
                }
                "git.config_write" => {
                    self.repointed.extend(repointed_remote(effect, world));
                }
                "git.push_request" => self.pushes.extend(remote_push(effect, world)),
                "git.index_write" | "git.ref_update" | "git.history_rewrite" => {
                    if let Some(staging) = project_git_staging(plan, plan_index, index, world)
                        && !self.staging.iter().any(|existing| {
                            existing.worktree == staging.worktree
                                && existing.paths == staging.paths
                                && existing.unnamed == staging.unnamed
                                && existing.commit == staging.commit
                                && existing.forced == staging.forced
                        })
                    {
                        self.staging.push(staging);
                    }
                }
                _ => {}
            }
            if operation == "filesystem.read"
                && let Some(selection) = file_read_selection(global_index, effect, world)
            {
                self.selections.push(selection);
            }
            if operation == "filesystem.read" && reads_secret_file(annotations.get(index)) {
                self.secret_sources.push(global_index);
            }
        }
        for effect in &plan.effects {
            if effect.operation.as_str() == "git.remote_sync"
                && matches!(effect.attributes.get("clone"), Some(AttrValue::Bool(true)))
            {
                for clone_path in self.write_effects[write_effects_start..]
                    .iter()
                    .filter(|(write, _)| {
                        plan.effects[*write - effect_offset].execution == effect.execution
                    })
                    .map(|(_, path)| path.clone())
                {
                    if !self.clones.contains(&clone_path) {
                        self.clones.push(clone_path);
                    }
                }
            }
        }
        self.record_opaque_write_sources(plan, opaque_start, effect_offset, world);
        self.add_launched_programs(plan, &file_content, world);
        for node in &plan.execution_graph.nodes {
            self.add_scheduled_launches(plan, node, writes_start, effect_offset, world);
            self.add_build_folders(node, world);
        }
    }

    /// Whether the call reads, writes, runs or sends anything a rule reads
    /// the ledger for.
    pub(super) fn needs_ledger(&self) -> bool {
        self.runs_code
            || self.sends
            || !self.touches.is_empty()
            || !self.staging.is_empty()
            || !self.launches.is_empty()
            || !self.pushes.is_empty()
    }
}

/// How the block record names a resource other than a file: a host, a
/// repository, an environment variable or credential store (never its
/// value), or a pattern.
fn resource_name(resource: &ResourceExpr, world: &dyn World) -> Option<String> {
    match resource {
        ResourceExpr::Concrete { identity } => match identity {
            ResourceIdentity::NetworkEndpoint { host, .. } => Some(host.clone()),
            ResourceIdentity::EnvironmentVariable { name } => Some(format!("env:{name}")),
            ResourceIdentity::GitRepository {
                worktree, git_dir, ..
            } => worktree
                .as_deref()
                .or(git_dir.as_deref())
                .and_then(concrete_path)
                .map(|path| format!("git:{}", world.canonical(path))),
            ResourceIdentity::CredentialStore {
                provider, store, ..
            } => Some(match store {
                Some(store) => format!("credential:{provider}/{store}"),
                None => format!("credential:{provider}"),
            }),
            _ => None,
        },
        ResourceExpr::Pattern { pattern } => Some(pattern.to_string()),
        _ => None,
    }
}

fn concrete_path(resource: &ResourceExpr) -> Option<&str> {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path),
        _ => None,
    }
}

fn argv_literal(expr: &ResourceExpr) -> Option<&str> {
    match expr {
        ResourceExpr::Literal { value } => Some(value),
        _ => None,
    }
}
