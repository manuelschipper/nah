use nah_effinterp::package_manager::runs_project_code;
use nah_proto::effinterp_proto::{ExecutionContent, ExecutionNode, Plan, Subject, content_digest};
use serde::Serialize;

use super::super::base_name;
use super::file_content::CallFileContent;
use super::{CallFacts, World, argv_literal, concrete_path};

/// Programs that build, install or test a folder and so run code from it,
/// whether or not the plan names the files they run.
const BUILD_TOOLS: &[&str] = &[
    "tox", "nox", "pytest", "deno", "make", "gmake", "cmake", "rake", "gradle", "gradlew", "mvn",
    "mvnw",
];

/// A file content an interpreter runs as its program.
#[derive(PartialEq, Eq, Serialize)]
pub(in crate::session_memory) struct ProgramContent {
    pub(in crate::session_memory) path: Option<String>,
    /// The content's digest, where the plan, an earlier write of the call or
    /// the file on disk gives it.
    pub(in crate::session_memory) digest: Option<String>,
    /// The launching program's arguments, which select a Makefile's targets
    /// or a manifest's scripts.
    pub(in crate::session_memory) argv: Vec<String>,
    /// The plan walks these bytes as an execution's source with no boundary
    /// there, so its own effects, and the call's decision of them, are what
    /// running them does. `false` where the digest comes from the call's
    /// earlier write or the disk alone, or the program runs later, outside
    /// the call.
    pub(in crate::session_memory) followed: bool,
}

impl CallFacts {
    /// An execution graph launch runs at its own or its requester's first
    /// effect, so a later file write cannot change its program content.
    pub(super) fn add_launched_programs(
        &mut self,
        plan: &Plan,
        file_content: &CallFileContent,
        world: &dyn World,
    ) {
        let argv = |node: u32| -> Vec<String> {
            plan.execution_graph
                .nodes
                .get(node as usize)
                .map(|node| {
                    node.argv
                        .iter()
                        .filter_map(argv_literal)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        for (position, node) in plan.execution_graph.nodes.iter().enumerate() {
            let Some(input) = &node.input else {
                continue;
            };
            let path = node
                .selected_source_path()
                .map(|path| world.canonical(path));
            let runs_at = plan
                .effects
                .iter()
                .position(|effect| {
                    let node = effect.execution.0 as usize;
                    node == position || node == input.requester.0 as usize
                })
                .unwrap_or(plan.effects.len());
            // What the launch runs: the plan's content, the call's own
            // earlier write, or the file on disk. A file outside the work
            // tree the plan does not read is hashed here.
            let digest = match &input.content {
                ExecutionContent::Observed { digest }
                | ExecutionContent::Predicted { digest, .. } => Some(digest.clone()),
                ExecutionContent::Unobserved { .. } => path
                    .as_deref()
                    .and_then(|path| file_content.file_digest_before(path, runs_at, world)),
            };
            if let Some(path) = &path {
                let launch = (path.clone(), input.requester_component.clone(), false);
                if !self.launches.contains(&launch) {
                    self.launches.push(launch);
                }
            }
            let program = ProgramContent {
                path,
                followed: node.boundary.is_none()
                    && !matches!(input.content, ExecutionContent::Unobserved { .. }),
                digest,
                argv: argv(input.requester.0),
            };
            if !self.programs.contains(&program) {
                self.programs.push(program);
            }
            self.runs_code = true;
        }
    }

    /// Build tools can run code from their working directory and path
    /// arguments even when the plan names no program file.
    pub(super) fn add_build_folders(&mut self, node: &ExecutionNode, world: &dyn World) {
        let words: Vec<&str> = node.argv.iter().filter_map(argv_literal).collect();
        if words.first().is_some_and(|program| {
            let program = base_name(program);
            BUILD_TOOLS.contains(&program) || runs_project_code(program)
        }) {
            self.runs_code = true;
            let cwd = node
                .cwd
                .as_ref()
                .and_then(concrete_path)
                .map(|path| world.canonical(path));
            if let Some(cwd) = &cwd {
                if !self.builds.contains(cwd) {
                    self.builds.push(cwd.clone());
                }
                for folder in words[1..]
                    .iter()
                    .filter(|word| !word.starts_with('-') && word.contains('/'))
                    .map(|word| {
                        world.canonical(&if word.starts_with('/') {
                            (*word).to_owned()
                        } else {
                            format!("{cwd}/{word}")
                        })
                    })
                {
                    if !self.builds.contains(&folder) {
                        self.builds.push(folder);
                    }
                }
            }
        }
    }

    /// A read whose bytes reach an interpreter as program content adds a
    /// program when the launches already collected do not account for it.
    pub(super) fn add_program_reads(
        &mut self,
        plan: &Plan,
        flow: &super::super::flow::PlanFlow,
        effect_offset: usize,
        touch_start: usize,
        world: &dyn World,
    ) {
        let mut reached = Vec::new();
        for touch in &self.touches[touch_start..] {
            let local_effect = touch.effect - effect_offset;
            // A launch's own read of its program is that launch, whose
            // arguments select what of it runs.
            let launched = self
                .programs
                .iter()
                .any(|program| program.path.as_ref() == Some(&touch.path));
            if !launched
                && plan.effects[local_effect].operation.as_str() == "filesystem.read"
                && flow.reaches_program_local(local_effect)
            {
                let digest = touch.own.clone().or_else(|| world.digest(&touch.path));
                let program = ProgramContent {
                    path: Some(touch.path.clone()),
                    followed: digest
                        .as_deref()
                        .is_some_and(|digest| plan_walks_program_content(plan, digest)),
                    digest,
                    argv: Vec::new(),
                };
                if !self.programs.contains(&program) && !reached.contains(&program) {
                    reached.push(program);
                }
            }
        }
        self.runs_code |= !reached.is_empty();
        self.programs.extend(reached);
    }
}

/// Whether an execution of `plan` with no boundary walks the program text
/// whose digest is `digest`: as read (`cat run.sh | sh`), or as a command
/// substitution leaves it, without its trailing newline
/// (`eval "$(cat run.sh)"`).
fn plan_walks_program_content(plan: &Plan, digest: &str) -> bool {
    plan.execution_graph.nodes.iter().any(|node| {
        let (None, Subject::Shell { source, .. } | Subject::Source { source, .. }) =
            (&node.boundary, &node.subject)
        else {
            return false;
        };
        content_digest(source.as_bytes()) == digest
            || content_digest(format!("{source}\n").as_bytes()) == digest
    })
}
