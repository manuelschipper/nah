use std::collections::BTreeSet;

use nah_proto::effinterp_proto::{
    BoundaryReason, CommandShell, ExecutionEdgeKind, Plan, ProvenanceKind, Subject,
};
use serde::Serialize;

use super::CallFacts;

impl CallFacts {
    /// Export shell diagnostics for the root source. Unresolved command lines
    /// cover whole lines launched directly by the root.
    pub(crate) fn export_shell_diagnostics(plan: &Plan, export: &mut serde_json::Value) {
        let Subject::Shell {
            source, context, ..
        } = &plan.subject
        else {
            return;
        };
        if context.shell != CommandShell::Zsh
            && let Some(byte_offset) = nah_effinterp::bash_initial_syntax_error(source)
        {
            export["shell_syntax_error"] = serde_json::to_value(ShellSyntaxError {
                shell: CommandShell::Bash,
                byte_offset,
                rejects_call: context.shell.is_bash().then_some(true),
            })
            .expect("shell syntax error serializes");
        }
        let ranges = unresolved_command_lines(plan, source);
        if !ranges.is_empty() {
            export["unresolved_command_lines"] =
                serde_json::to_value(ranges).expect("line ranges serialize");
        }
    }
}

#[derive(Serialize)]
struct ShellSyntaxError {
    shell: CommandShell,
    byte_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    rejects_call: Option<bool>,
}

#[derive(Serialize)]
struct LineRange {
    start_line: usize,
    end_line: usize,
}

fn unresolved_command_lines(plan: &Plan, source: &str) -> Vec<LineRange> {
    let graph = &plan.execution_graph;
    let root_launches: BTreeSet<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.from == graph.entry && edge.kind == ExecutionEdgeKind::Launch)
        .map(|edge| edge.to.0)
        .collect();
    let spans: Vec<_> = plan
        .boundaries
        .iter()
        .filter(|boundary| boundary.reason == BoundaryReason::UNMODELED_COMMAND)
        .filter_map(|boundary| {
            let [argument] = boundary.provenance.as_slice() else {
                return None;
            };
            let argument = &plan.provenance[argument.0 as usize];
            let (ProvenanceKind::Argument { index: 0 }, [execution]) =
                (&argument.kind, argument.antecedents.as_slice())
            else {
                return None;
            };
            let execution = &plan.provenance[execution.0 as usize];
            let (ProvenanceKind::Execution { node }, [span]) =
                (&execution.kind, execution.antecedents.as_slice())
            else {
                return None;
            };
            let span = &plan.provenance[span.0 as usize];
            match span.kind {
                ProvenanceKind::SourceSpan { start, end }
                    if span.antecedents.is_empty() && root_launches.contains(node) =>
                {
                    Some((start as usize, end as usize))
                }
                _ => None,
            }
        })
        .collect();
    if spans.is_empty() {
        return Vec::new();
    }
    let line_starts: Vec<_> = std::iter::once(0)
        .chain(source.match_indices('\n').map(|(offset, _)| offset + 1))
        .collect();
    let lines: BTreeSet<_> = spans
        .into_iter()
        .filter_map(|(start, end)| {
            let first = line_starts.partition_point(|offset| *offset <= start);
            let last = line_starts.partition_point(|offset| *offset < end);
            let line_end = line_starts.get(last).copied().unwrap_or(source.len());
            let before = source.get(line_starts[first - 1]..start)?;
            let after = source.get(end..line_end)?;
            (start < end && before.trim().is_empty() && after.trim().is_empty())
                .then_some((first, last))
        })
        .collect();
    let mut ranges: Vec<LineRange> = Vec::new();
    for (start_line, end_line) in lines {
        if let Some(range) = ranges.last_mut()
            && start_line <= range.end_line + 1
        {
            range.end_line = range.end_line.max(end_line);
        } else {
            ranges.push(LineRange {
                start_line,
                end_line,
            });
        }
    }
    ranges
}
