//! What one call's plan says it reads, writes, runs, fetches and stages, for
//! the session rules and the ledger.
//! `CallFacts::of` composes the projections in plan and launch order.

mod background_launch;
mod file_content;
mod file_read_selection;
mod git_staging;
mod mode_changes_before_create;
mod program_execution;
mod scheduled_launches;
mod secret_sources;
mod shell_diagnostics;

use nah_proto::effect_annotation::EffectAnnotation;
use nah_proto::effinterp_proto::{AttrValue, Plan, ResourceExpr, ResourceIdentity};
use serde::Serialize;

use super::flow::Flow;
use super::world::World;
use background_launch::leaves_running;
pub(super) use file_content::FileContentTouch;
use file_content::{CallFileContent, OpaqueFileWrite, WrittenFile};
use file_read_selection::file_read_selection;
pub(super) use file_read_selection::{FileReadScope, FileReadSelection};
pub(super) use git_staging::GitStaging;
use git_staging::project_git_staging;
use program_execution::ProgramContent;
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
    /// Archives the call reads and the folder it extracts them into.
    pub(super) extractions: Vec<(String, String)>,
    pub(super) staging: Vec<GitStaging>,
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

    pub(super) fn of(
        tool: &str,
        input: &serde_json::Value,
        plan: Option<(&Plan, &[EffectAnnotation])>,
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
        if let Some((plan, annotations)) = plan {
            facts.add_plan(plan, annotations, world);
            facts.flow = Some(Flow::of(plan));
            facts.add_program_reads(plan, world);
        }
        facts
    }

    fn add_plan(&mut self, plan: &Plan, annotations: &[EffectAnnotation], world: &dyn World) {
        let mut file_content = CallFileContent::default();
        for (index, effect) in plan.effects.iter().enumerate() {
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
                self.touches
                    .push(file_content.file_content_touch(index, operation, path.clone()));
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
                        Some(path) => {
                            file_content.record_file_write(self, index, effect, path, world)
                        }
                        None => self.record_archive_extraction(plan, index, effect, world),
                    }
                }
                "filesystem.move" => {}
                "process.code_execution" => self.runs_code = true,
                "network.listen" => {}
                "network.download" => {
                    self.downloads.push(index);
                    self.sends = true;
                }
                "network.request" => {
                    self.unseen.push(index);
                    self.sends = true;
                }
                "process.stream_transform"
                    if matches!(
                        effect.attributes.get("transform"),
                        Some(AttrValue::String(transform)) if transform == "decode" || transform == "extract"
                    ) =>
                {
                    self.unseen.push(index);
                }
                _ if operation.starts_with("network.") => self.sends = true,
                _ if operation.starts_with("credential.read") => self.secret_sources.push(index),
                "environment.read" => {
                    self.record_secret_environment_read(index, effect, world);
                }
                "git.index_write" | "git.ref_update" | "git.history_rewrite" => {
                    if let Some(staging) = project_git_staging(plan, index, world) {
                        self.staging.push(staging);
                    }
                }
                _ => {}
            }
            if operation == "filesystem.read"
                && let Some(selection) = file_read_selection(index, effect, world)
            {
                self.selections.push(selection);
            }
            if operation == "filesystem.read" && reads_secret_file(annotations.get(index)) {
                self.secret_sources.push(index);
            }
        }
        for effect in &plan.effects {
            if effect.operation.as_str() == "git.remote_sync"
                && matches!(effect.attributes.get("clone"), Some(AttrValue::Bool(true)))
            {
                self.clones.extend(
                    self.write_effects
                        .iter()
                        .filter(|(write, _)| plan.effects[*write].execution == effect.execution)
                        .map(|(_, path)| path.clone()),
                );
            }
        }
        self.record_opaque_write_sources(plan, world);
        self.add_launched_programs(plan, &file_content, world);
        for node in &plan.execution_graph.nodes {
            self.add_scheduled_launches(plan, node, world);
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
