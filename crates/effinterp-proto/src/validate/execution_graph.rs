mod execution_input;

use execution_input::valid_execution_input;

use super::ValidationError;
use super::provenance::validate_provenance_refs;
use super::subject::validate_subject;
use crate::plan::Plan;

/// Execution graph edges follow node order. Cycle edges point back or to the same node.
pub(super) fn validate_execution_graph(plan: &Plan, errors: &mut Vec<ValidationError>) {
    let execution_count = plan.execution_graph.nodes.len() as u32;
    if execution_count == 0 || plan.execution_graph.entry.0 >= execution_count {
        errors.push(ValidationError::MissingExecutionEntry);
    }
    let mut incoming = vec![0usize; execution_count as usize];
    for (i, node) in plan.execution_graph.nodes.iter().enumerate() {
        if !valid_execution_input(node, i) {
            errors.push(ValidationError::InvalidExecutionInput { node: i });
        }
        if let Err(error) = validate_subject(&node.subject) {
            errors.push(ValidationError::InvalidSubject { error });
        }
        if let Some(boundary) = node.boundary
            && boundary.0 as usize >= plan.boundaries.len()
        {
            errors.push(ValidationError::DanglingBoundaryRef {
                node: i,
                boundary: boundary.0,
            });
        }
        validate_provenance_refs(
            &plan.provenance,
            format!("execution_graph.nodes[{i}]"),
            &node.evidence,
            errors,
        );
        if node.streams.stdin.is_some() && node.streams.stdin_value.is_some() {
            errors.push(ValidationError::ConflictingStdinSources { node: i });
        }
        if let Some(value) = &node.streams.stdin_value {
            validate_provenance_refs(
                &plan.provenance,
                format!("execution_graph.nodes[{i}].streams.stdin_value"),
                &value.provenance,
                errors,
            );
        }
        for stream in [
            node.streams.stdin.as_ref(),
            node.streams.stdout.as_ref(),
            node.streams.stderr.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if stream.node.0 >= execution_count {
                errors.push(ValidationError::DanglingExecutionRef {
                    context: format!("execution_graph.nodes[{i}].streams"),
                    node: stream.node.0,
                });
            }
        }
    }
    for (i, edge) in plan.execution_graph.edges.iter().enumerate() {
        for reference in [edge.from, edge.to] {
            if reference.0 >= execution_count {
                errors.push(ValidationError::DanglingExecutionRef {
                    context: format!("execution_graph.edges[{i}]"),
                    node: reference.0,
                });
            }
        }
        if edge.to.0 < execution_count {
            incoming[edge.to.0 as usize] += 1;
        }
        if (!edge.cycle && edge.to.0 <= edge.from.0) || (edge.cycle && edge.to.0 > edge.from.0) {
            errors.push(ValidationError::ExecutionEdgeOrder { edge: i });
        }
        validate_provenance_refs(
            &plan.provenance,
            format!("execution_graph.edges[{i}]"),
            &edge.evidence,
            errors,
        );
    }
    for (i, count) in incoming.into_iter().enumerate() {
        if i != plan.execution_graph.entry.0 as usize && count == 0 {
            errors.push(ValidationError::ExecutionNodeWithoutIncoming { node: i });
        }
    }
}
