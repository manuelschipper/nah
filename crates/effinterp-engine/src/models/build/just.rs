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

/// A Justfile recipe marked `no-cd` keeps the invocation's working directory.
pub(super) struct Just;

impl CommandModel for Just {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "build/just@v6"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["just"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let Ok((file, directories, target)) = just_invocation(ctx) else {
            unresolved_build_target(
                builder,
                model_node,
                "just options are not statically supported",
            );
            return;
        };
        let mut build = BuildTargetContext::new(ctx);
        let files = file
            .as_deref()
            .map(|file| vec![file])
            .unwrap_or_else(|| vec!["justfile", "Justfile"]);
        super::unread_build_files(builder, ctx, model_node, &build.cwd_resource, &files);
        let resolved =
            resolve_first_build_source(ctx, builder, build.runtime_cwd.as_deref(), files);
        let Some((origin, source)) =
            require_build_source(builder, model_node, resolved, "justfile is not recoverable")
        else {
            return;
        };
        let Some(recipe) = just_recipe(
            &source,
            target
                .as_ref()
                .map(|(_, value, arguments)| (value.as_str(), *arguments)),
        ) else {
            unresolved_build_target(builder, model_node, "just recipe is not recoverable");
            return;
        };
        if !recipe.no_cd {
            if directories.is_empty() {
                if let Some(directory) = file
                    .as_deref()
                    .and_then(|file| file.rsplit_once('/').map(|(directory, _)| directory))
                    .filter(|directory| !directory.is_empty())
                    && !build.descend(directory)
                {
                    unresolved_build_target(
                        builder,
                        model_node,
                        "justfile directory is not repository-relative",
                    );
                    return;
                }
            } else {
                for directory in directories {
                    if !build.descend(&directory) {
                        unresolved_build_target(
                            builder,
                            model_node,
                            "just working directory is not repository-relative",
                        );
                        return;
                    }
                }
            }
            for directory in &recipe.working_directories {
                if !build.descend(directory) {
                    unresolved_build_target(
                        builder,
                        model_node,
                        "just recipe working directory is not repository-relative",
                    );
                    return;
                }
            }
        }
        let mut provenance = vec![model_node];
        if let Some((index, _, _)) = target {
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
            "just recipe contains unresolved interpolation",
        );
    }
}

/// Justfile path, `--working-directory` operands, and the target's index, name, and argument count.
type JustInvocation = (Option<String>, Vec<String>, Option<(usize, String, usize)>);

fn just_invocation(ctx: &InvocationCtx<'_>) -> Result<JustInvocation, ()> {
    let mut file = None;
    let mut directories = Vec::new();
    let mut target = None;
    let mut index = 1;
    while index < ctx.argv.len() {
        let value = ctx.argv[index].as_literal().ok_or(())?;
        if matches!(value, "-f" | "--justfile" | "-d" | "--working-directory") {
            let operand = ctx
                .argv
                .get(index + 1)
                .and_then(|word| word.as_literal())
                .ok_or(())?;
            if matches!(value, "-f" | "--justfile") {
                file = Some(operand.to_string());
            } else {
                directories.push(operand.to_string());
            }
            index += 2;
        } else if let Some(operand) = value.strip_prefix("--justfile=") {
            file = Some(operand.to_string());
            index += 1;
        } else if let Some(operand) = value.strip_prefix("--working-directory=") {
            directories.push(operand.to_string());
            index += 1;
        } else if value.starts_with('-') {
            return Err(());
        } else {
            target = Some((index, value.to_string(), ctx.argv.len() - index - 1));
            break;
        }
    }
    if !directories.is_empty() && file.is_none() {
        return Err(());
    }
    Ok((file, directories, target))
}

fn just_recipe(source: &str, requested: Option<(&str, usize)>) -> Option<BuildRecipe> {
    let lines: Vec<&str> = source.lines().collect();
    let mut default_working_directory = None;
    for line in &lines {
        if line.starts_with(char::is_whitespace) {
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed
            .strip_prefix("set shell")
            .is_some_and(|rest| rest.trim_start().starts_with(":="))
        {
            return None;
        }
        if let Some(directory) = just_setting_working_directory(trimmed) {
            if default_working_directory.is_some() {
                return None;
            }
            default_working_directory = Some(directory);
        }
    }
    let mut index = 0;
    let mut working_directory = None;
    let mut no_cd = false;
    while index < lines.len() {
        let line = lines[index];
        let trimmed = line.trim();
        if !line.starts_with(char::is_whitespace) && trimmed.starts_with('[') {
            let attributes = just_attributes(trimmed)?;
            if let Some(directory) = attributes.working_directory {
                working_directory = Some(directory);
            }
            no_cd |= attributes.no_cd;
            index += 1;
            continue;
        }
        let header_line = line.strip_prefix('@').unwrap_or(line);
        if !line.starts_with(char::is_whitespace)
            && !header_line.starts_with('#')
            && let Some((header, dependencies)) = header_line.split_once(':')
            && !dependencies.trim_start().starts_with('=')
            && let Some(name) = header.split_whitespace().next()
            && requested.is_none_or(|(requested, _)| requested == name)
        {
            if !dependencies.trim().is_empty() {
                return None;
            }
            let arguments = requested.map_or(0, |(_, arguments)| arguments);
            if !just_arguments_match(header, arguments) {
                return None;
            }
            let mut working_directories = Vec::new();
            if !no_cd {
                for directory in [default_working_directory.clone(), working_directory.take()] {
                    match directory {
                        Some(Ok(directory)) => working_directories.push(directory),
                        Some(Err(())) => return None,
                        None => {}
                    }
                }
            }
            let mut recipe = Vec::new();
            index += 1;
            while index < lines.len()
                && (lines[index].starts_with(char::is_whitespace) || lines[index].trim().is_empty())
            {
                let mut command = lines[index].trim();
                if command.starts_with("#!") {
                    return None;
                }
                loop {
                    command = command.trim_start();
                    let Some(rest) = command
                        .strip_prefix('@')
                        .or_else(|| command.strip_prefix('-'))
                    else {
                        break;
                    };
                    command = rest;
                }
                if !command.is_empty() {
                    recipe.push((!command.contains("{{")).then(|| command.to_string()));
                }
                index += 1;
            }
            return Some(BuildRecipe {
                commands: recipe,
                working_directories,
                no_cd,
            });
        } else {
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                working_directory = None;
                no_cd = false;
            }
            index += 1;
        }
    }
    None
}

struct JustAttributes {
    working_directory: Option<Result<String, ()>>,
    no_cd: bool,
}

fn just_attributes(line: &str) -> Option<JustAttributes> {
    let line = line.strip_prefix('[')?;
    let (attributes, suffix) = line.rsplit_once(']')?;
    if !suffix.trim().is_empty() && !suffix.trim_start().starts_with('#') {
        return None;
    }
    let mut result = JustAttributes {
        working_directory: None,
        no_cd: false,
    };
    for attribute in attributes.split(',').map(str::trim) {
        if attribute == "no-cd" {
            result.no_cd = true;
        } else if attribute.starts_with("working-directory") {
            if result.working_directory.is_some() {
                return None;
            }
            result.working_directory = Some(just_working_directory(attribute));
        }
    }
    Some(result)
}

fn just_working_directory(attribute: &str) -> Result<String, ()> {
    let argument = attribute
        .strip_prefix("working-directory(")
        .and_then(|value| value.strip_suffix(')'))
        .map(str::trim)
        .ok_or(())?;
    unquote_build_literal(argument)
        .filter(|value| !value.contains(['\\', '\n', '\r']))
        .ok_or(())
}

fn just_setting_working_directory(line: &str) -> Option<Result<String, ()>> {
    let rest = line.strip_prefix("set working-directory")?;
    Some(
        rest.trim_start()
            .strip_prefix(":=")
            .map(str::trim)
            .ok_or(())
            .and_then(|value| {
                unquote_build_literal(value)
                    .filter(|value| !value.contains(['\\', '\n', '\r']))
                    .ok_or(())
            }),
    )
}

fn just_arguments_match(header: &str, arguments: usize) -> bool {
    let mut minimum = 0;
    let mut maximum = Some(0);
    for parameter in header.split_whitespace().skip(1) {
        if parameter.starts_with('*') {
            maximum = None;
        } else if parameter.starts_with('+') {
            minimum += 1;
            maximum = None;
        } else {
            if !parameter.contains('=') {
                minimum += 1;
            }
            if let Some(maximum) = &mut maximum {
                *maximum += 1;
            }
        }
    }
    arguments >= minimum && maximum.is_none_or(|maximum| arguments <= maximum)
}
