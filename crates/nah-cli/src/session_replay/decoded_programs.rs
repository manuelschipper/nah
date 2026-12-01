use nah_proto::effinterp_proto;
use serde_json::{Value, json};

/// The decoded programs export uses only execution nodes with a selected source path.
pub(super) fn export_decoded_programs(plan: &effinterp_proto::Plan, facts: &mut Value) {
    let programs: Vec<_> = plan
        .execution_graph
        .nodes
        .iter()
        .enumerate()
        .filter_map(|(index, node)| {
            let effinterp_proto::ExecutionSelector::DecodedFile { steps } =
                &node.input.as_ref()?.selector
            else {
                return None;
            };
            let path = node.selected_source_path()?;
            Some(json!({"execution": index, "input_path": path, "steps": steps}))
        })
        .collect();
    if !programs.is_empty() {
        facts["decoded_programs"] = json!(programs);
    }
}

#[cfg(test)]
mod tests;
