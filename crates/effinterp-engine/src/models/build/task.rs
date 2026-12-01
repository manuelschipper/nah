use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::common::arg_node;
use crate::models::{CommandModel, InvocationCtx};

use super::target_execution::{
    BuildRecipe, BuildTargetContext, nest_build_recipe, unlocated_build_recipe_lines,
};
use super::target_source::{
    require_build_source, resolve_first_build_source, unresolved_build_target,
};
use super::unquote_build_literal;

/// Taskfile commands use the selected task's directory and leave template expansions unresolved.
pub(super) struct Task;

impl CommandModel for Task {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "build/task@v6"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["task", "go-task"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let Ok((file, directory, target)) = task_invocation(ctx) else {
            unresolved_build_target(
                builder,
                model_node,
                "task options are not statically supported",
            );
            return;
        };
        let mut build = BuildTargetContext::new(ctx);
        if file.is_none()
            && let Some(directory) = directory.as_deref()
            && !build.descend(directory)
        {
            unresolved_build_target(
                builder,
                model_node,
                "task working directory is not repository-relative",
            );
            return;
        }
        let files = file.as_deref().map(|file| vec![file]).unwrap_or_else(|| {
            vec![
                "Taskfile.yml",
                "Taskfile.yaml",
                "taskfile.yml",
                "taskfile.yaml",
            ]
        });
        super::unread_build_files(builder, ctx, model_node, &build.cwd_resource, &files);
        let resolved =
            resolve_first_build_source(ctx, builder, build.runtime_cwd.as_deref(), files);
        let Some((origin, source)) =
            require_build_source(builder, model_node, resolved, "Taskfile is not recoverable")
        else {
            return;
        };
        if file.is_some() {
            let execution_directory = directory.as_deref().or_else(|| {
                file.as_deref()
                    .and_then(|file| file.rsplit_once('/').map(|(directory, _)| directory))
                    .filter(|directory| !directory.is_empty())
            });
            if let Some(directory) = execution_directory
                && !build.descend(directory)
            {
                unresolved_build_target(
                    builder,
                    model_node,
                    "task working directory is not repository-relative",
                );
                return;
            }
        }
        let name = target.as_ref().map_or("default", |(_, name)| name.as_str());
        let Some(recipe) = task_recipe(&source, name) else {
            unresolved_build_target(
                builder,
                model_node,
                format!("task target {name:?} is not recoverable"),
            );
            return;
        };
        for directory in &recipe.working_directories {
            if !build.descend(directory) {
                unresolved_build_target(
                    builder,
                    model_node,
                    "task working directory is not repository-relative",
                );
                return;
            }
        }
        let mut provenance = vec![model_node];
        if let Some((index, _)) = target {
            provenance.push(arg_node(builder, ctx, index as u32));
        }
        nest_build_recipe(
            builder,
            ctx,
            model_node,
            &provenance,
            &origin,
            &build,
            unlocated_build_recipe_lines(recipe.commands),
            "task command contains unresolved template expansion",
        );
    }
}

/// Taskfile path, `--dir` operand, and the target's index and name.
type TaskInvocation = (Option<String>, Option<String>, Option<(usize, String)>);

fn task_invocation(ctx: &InvocationCtx<'_>) -> Result<TaskInvocation, ()> {
    let mut file = None;
    let mut directory = None;
    let mut target = None;
    let mut index = 1;
    while index < ctx.argv.len() {
        let value = ctx.argv[index].as_literal().ok_or(())?;
        if matches!(value, "-t" | "--taskfile" | "-d" | "--dir") {
            let operand = ctx
                .argv
                .get(index + 1)
                .and_then(|word| word.as_literal())
                .ok_or(())?
                .to_string();
            if matches!(value, "-t" | "--taskfile") {
                file = Some(operand);
            } else {
                directory = Some(operand);
            }
            index += 2;
        } else if let Some(operand) = value.strip_prefix("--taskfile=") {
            file = Some(operand.to_string());
            index += 1;
        } else if let Some(operand) = value.strip_prefix("--dir=") {
            directory = Some(operand.to_string());
            index += 1;
        } else if value.starts_with('-') {
            return Err(());
        } else {
            if target.is_some() {
                return Err(());
            }
            target = Some((index, value.to_string()));
            index += 1;
        }
    }
    Ok((file, directory, target))
}

fn task_recipe(source: &str, requested: &str) -> Option<BuildRecipe> {
    let lines: Vec<&str> = source.lines().collect();
    let tasks = lines.iter().position(|line| line.trim() == "tasks:")?;
    let tasks_indent = indent(lines[tasks]);
    let target_indent = lines[tasks + 1..]
        .iter()
        .filter(|line| !line.trim().is_empty() && indent(line) > tasks_indent)
        .map(|line| indent(line))
        .min()?;
    let mut index = tasks + 1;
    while index < lines.len() {
        let line = lines[index];
        if !line.trim().is_empty() && indent(line) <= tasks_indent {
            break;
        }
        let trimmed = line.trim();
        if indent(line) == target_indent && trimmed.strip_suffix(':') == Some(requested) {
            let start = index + 1;
            let end = lines[start..]
                .iter()
                .position(|line| !line.trim().is_empty() && indent(line) <= target_indent)
                .map_or(lines.len(), |offset| start + offset);
            let field_indent = lines[start..end]
                .iter()
                .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
                .map(|line| indent(line))
                .min()?;
            let mut commands = None;
            let mut working_directory = None;
            index = start;
            while index < end {
                let line = lines[index];
                let field = (indent(line) == field_indent)
                    .then(|| task_mapping_entry(line.trim()))
                    .flatten();
                if field
                    .as_ref()
                    .is_some_and(|(key, _)| matches!(key.as_str(), "deps" | "env" | "status"))
                {
                    return None;
                }
                if let Some((key, value)) = &field
                    && key == "dir"
                {
                    working_directory = Some(task_yaml_scalar(value)?);
                    index += 1;
                    continue;
                }
                if field
                    .as_ref()
                    .is_some_and(|(key, value)| key == "cmds" && value.is_empty())
                {
                    let cmds_indent = indent(line);
                    index += 1;
                    let mut recovered = Vec::new();
                    let mut command_indent = None;
                    while index < end {
                        let command_line = lines[index];
                        if !command_line.trim().is_empty() && indent(command_line) <= cmds_indent {
                            break;
                        }
                        let line_indent = indent(command_line);
                        let command = command_line
                            .trim()
                            .strip_prefix("- ")
                            .filter(|_| command_indent.is_none_or(|indent| indent == line_indent))
                            .map(|value| {
                                command_indent.get_or_insert(line_indent);
                                match value.split_once(':') {
                                    Some(("cmd", command)) => Some(command.trim()),
                                    Some((key, _))
                                        if !key.is_empty()
                                            && key.chars().all(|ch| {
                                                ch.is_ascii_alphanumeric() || ch == '_'
                                            }) =>
                                    {
                                        None
                                    }
                                    _ => Some(value),
                                }
                            });
                        if let Some(command) = command {
                            let command = command
                                .filter(|command| !command.is_empty())
                                .map(unquote_or_verbatim);
                            recovered.push(command.filter(|command| !command.contains("{{")));
                        }
                        index += 1;
                    }
                    commands = Some(recovered);
                    continue;
                }
                index += 1;
            }
            return commands
                .filter(|commands| !commands.is_empty())
                .map(|commands| BuildRecipe {
                    commands,
                    working_directories: working_directory.into_iter().collect(),
                    no_cd: false,
                });
        }
        index += 1;
    }
    None
}

fn task_mapping_entry(line: &str) -> Option<(String, &str)> {
    let (key, value) = line.split_once(':')?;
    let key = key.trim();
    let key = if key.starts_with(['"', '\'']) {
        unquote_build_literal(key)?
    } else {
        key.to_string()
    };
    Some((key, value.trim()))
}

fn task_yaml_scalar(value: &str) -> Option<String> {
    if let Some(value) = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    {
        return (!value.contains('\\') && !value.contains("{{")).then(|| value.to_string());
    }
    if let Some(value) = value
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
    {
        return (!value.contains('\'') && !value.contains("{{")).then(|| value.to_string());
    }
    if value.starts_with(['"', '\'', '|', '>', '&', '*', '!', '[', '{']) {
        return None;
    }
    let value = value
        .char_indices()
        .find(|(index, ch)| {
            *ch == '#'
                && value[..*index]
                    .chars()
                    .next_back()
                    .is_none_or(char::is_whitespace)
        })
        .map_or(value, |(index, _)| &value[..index])
        .trim_end();
    (!value.is_empty() && !value.contains(": ") && !value.contains("{{")).then(|| value.to_string())
}

fn unquote_or_verbatim(value: &str) -> String {
    unquote_build_literal(value).unwrap_or_else(|| value.to_string())
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}
