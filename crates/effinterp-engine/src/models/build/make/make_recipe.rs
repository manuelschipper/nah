use std::collections::BTreeMap;

use super::make_variables::expand_make_variables;
use crate::models::build::target_execution::BuildRecipeLine;

/// Recover a literal Make recipe only for a single rule without prerequisites.
pub(super) fn make_recipe(
    source: &str,
    requested: Option<&str>,
    variables: &BTreeMap<String, String>,
) -> Option<(String, Vec<BuildRecipeLine>)> {
    let mut offset = 0u32;
    let lines: Vec<(u32, &str)> = source
        .split_inclusive('\n')
        .map(|raw| {
            let line = raw.trim_end_matches(['\n', '\r']);
            let line_offset = offset;
            offset += raw.len() as u32;
            (line_offset, line)
        })
        .collect();
    let line_text: Vec<&str> = lines.iter().map(|(_, line)| *line).collect();
    if line_text
        .iter()
        .any(|line| unsupported_make_directive(line))
    {
        return None;
    }
    let default_goal = if requested.is_none() {
        make_default_goal(&line_text)?
    } else {
        None
    };
    let mut selected_target = requested.or(default_goal.as_deref()).map(str::to_string);
    let mut selected_recipe = None;
    let mut index = 0;
    while index < lines.len() {
        let (_, line) = lines[index];
        let header = line
            .split_once('#')
            .map_or(line, |(header, _)| header)
            .trim();
        if !line.starts_with('\t')
            && let Some((targets, prerequisites)) = header.split_once(':')
            && !targets.contains('=')
            && !prerequisites.trim_start().starts_with('=')
        {
            let names: Vec<_> = targets.split_whitespace().collect();
            let selected = if let Some(requested) = selected_target.as_deref() {
                names.contains(&requested)
            } else {
                let selected = names
                    .iter()
                    .find(|target| !target.starts_with('.') && !target.contains('%'));
                if let Some(selected) = selected {
                    selected_target = Some((*selected).to_string());
                }
                selected.is_some()
            };
            if !selected {
                index += 1;
                continue;
            }
            if names.iter().any(|target| target.contains(['$', '%']))
                || targets.trim_end().ends_with('&')
                || prerequisites.starts_with(':')
                || !prerequisites.trim().is_empty()
                || line.ends_with('\\')
            {
                return None;
            }
            let mut recipe = Vec::new();
            let mut continuation = false;
            index += 1;
            while index < lines.len() {
                let (line_offset, line) = lines[index];
                if line.trim().is_empty()
                    || (!line.starts_with('\t') && line.trim_start().starts_with('#'))
                {
                    index += 1;
                    continue;
                }
                if !line.starts_with('\t') {
                    break;
                }
                let mut command = line.trim_start_matches('\t');
                loop {
                    command = command.trim_start();
                    let Some(rest) = command
                        .strip_prefix('@')
                        .or_else(|| command.strip_prefix('-'))
                        .or_else(|| command.strip_prefix('+'))
                    else {
                        break;
                    };
                    command = rest;
                }
                if !command.is_empty() {
                    if continuation {
                        continuation = command.ends_with('\\');
                    } else if command.ends_with('\\') {
                        recipe.push(BuildRecipeLine {
                            refusal: make_line_refusal(command),
                            source: None,
                            source_span: None,
                        });
                        continuation = true;
                    } else {
                        let start = line_offset + (line.len() - command.len()) as u32;
                        let expanded = expand_make_variables(command, variables);
                        let refusal = make_line_refusal(&expanded);
                        recipe.push(BuildRecipeLine {
                            source: if refusal.is_some() {
                                None
                            } else {
                                make_shell_line(&expanded)
                            },
                            refusal,
                            // A shell position maps to the makefile only where
                            // no expansion moved the text.
                            source_span: (expanded == command)
                                .then_some((start, start + command.len() as u32)),
                        });
                    }
                }
                index += 1;
            }
            if !recipe.is_empty() || selected_recipe.is_none() {
                selected_recipe = Some(recipe);
            }
            continue;
        }
        index += 1;
    }
    Some((selected_target?, selected_recipe?))
}

fn unsupported_make_directive(line: &str) -> bool {
    if line.starts_with('\t') {
        return false;
    }
    let line = line
        .split_once('#')
        .map_or(line, |(before, _)| before)
        .trim();
    let directive = line.split_whitespace().next().unwrap_or_default();
    matches!(
        directive,
        "ifeq"
            | "ifneq"
            | "ifdef"
            | "ifndef"
            | "else"
            | "endif"
            | "include"
            | "-include"
            | "sinclude"
            | "define"
            | "endef"
            | "override"
            | "export"
            | "unexport"
            | "private"
            | "vpath"
    ) || line.starts_with(".RECIPEPREFIX")
        || make_shell_assignment(line)
}

fn make_shell_assignment(line: &str) -> bool {
    let line = line
        .strip_prefix("override ")
        .or_else(|| line.strip_prefix("export "))
        .unwrap_or(line)
        .trim_start();
    ["SHELL", ".SHELLFLAGS"].iter().any(|name| {
        line.strip_prefix(name).is_some_and(|rest| {
            let rest = rest.trim_start();
            ["::=", ":=", "?=", "+=", "!=", "="]
                .iter()
                .any(|operator| rest.starts_with(operator))
        })
    })
}

fn make_default_goal(lines: &[&str]) -> Option<Option<String>> {
    let mut default = None;
    for line in lines {
        if line.starts_with('\t') {
            continue;
        }
        let line = line
            .split_once('#')
            .map_or(*line, |(before, _)| before)
            .trim();
        let Some(rest) = line.strip_prefix(".DEFAULT_GOAL") else {
            continue;
        };
        let value = rest
            .trim_start()
            .strip_prefix(":=")
            .or_else(|| rest.trim_start().strip_prefix('='))?
            .trim();
        if value.is_empty() {
            default = None;
        } else if value.split_whitespace().count() == 1 && !value.contains(['$', '%']) {
            default = Some(value.to_string());
        } else {
            return None;
        }
    }
    Some(default)
}

fn make_line_refusal(line: &str) -> Option<String> {
    if matches!(
        line.split_whitespace().next(),
        Some("$(MAKE)" | "${MAKE}" | "make" | "gmake")
    ) {
        return Some("recursive make is not followed".to_string());
    }
    let mut chars = line.char_indices();
    while let Some((index, ch)) = chars.next() {
        if ch != '$' {
            continue;
        }
        match chars.next() {
            Some((_, '$')) => continue,
            Some((_, opener @ ('(' | '{'))) => {
                let closer = if opener == '(' { ')' } else { '}' };
                let end = line[index..]
                    .find(closer)
                    .map_or(line.len(), |end| index + end + 1);
                return Some(format!(
                    "make recipe contains expansion {}",
                    &line[index..end]
                ));
            }
            Some((next, ch)) => {
                return Some(format!(
                    "make recipe contains expansion {}",
                    &line[index..next + ch.len_utf8()]
                ));
            }
            None => return Some("make recipe contains expansion $".to_string()),
        }
    }
    line.ends_with('\\')
        .then(|| "make recipe contains continuation".to_string())
}

fn make_shell_line(line: &str) -> Option<String> {
    if line.ends_with('\\') {
        return None;
    }
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if ch != '$' {
            out.push(ch);
            continue;
        }
        if chars.next() == Some('$') {
            out.push('$');
        } else {
            return None;
        }
    }
    Some(out)
}
