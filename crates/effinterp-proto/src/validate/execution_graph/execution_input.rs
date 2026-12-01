use crate::validate::blake3_digest::valid_blake3_digest;
use crate::validate::resource_expr::validate_resource_expr_structure;
use crate::validate::resource_identity::resource_has_invalid_identity_fields;

/// An execution input names an earlier requester, and unobserved content requires a boundary.
pub(super) fn valid_execution_input(node: &crate::ExecutionNode, index: usize) -> bool {
    use crate::{
        ExecutionAssurance, ExecutionContent, ExecutionInputRole, ExecutionPhase,
        ExecutionSelection, ExecutionSelector,
    };
    let Some(input) = &node.input else {
        return true;
    };
    if input.requester.0 as usize >= index || input.requester_component.trim().is_empty() {
        return false;
    }
    if let Some(selected) = &input.selected {
        let mut errors = Vec::new();
        validate_resource_expr_structure(0, selected, &mut errors);
        if !errors.is_empty() || resource_has_invalid_identity_fields(selected) {
            return false;
        }
    }
    match &input.content {
        ExecutionContent::Observed { digest } | ExecutionContent::Predicted { digest, .. } => {
            if !valid_blake3_digest(digest) || input.selected.is_none() {
                return false;
            }
        }
        ExecutionContent::Unobserved { reason } => {
            if node.boundary.is_none() {
                return false;
            }
            if matches!(reason, crate::ExecutionInputReason::BudgetRefused { limit } if limit.is_empty())
            {
                return false;
            }
        }
    }
    match &input.selector {
        ExecutionSelector::Environment { variable } if variable.is_empty() => return false,
        ExecutionSelector::RuntimeOption { option } if option.is_empty() => return false,
        ExecutionSelector::Dependency { specifier } if specifier.is_empty() => return false,
        ExecutionSelector::Convention { name } if name.is_empty() => return false,
        ExecutionSelector::DecodedFile { steps }
            if steps.is_empty() || steps.iter().any(String::is_empty) =>
        {
            return false;
        }
        _ => {}
    }
    match &input.selection {
        ExecutionSelection::Direct { request } if request.is_empty() => return false,
        ExecutionSelection::Search {
            candidates,
            selected,
        } => {
            if candidates.is_empty() {
                return false;
            }
            let mut unique = std::collections::BTreeSet::new();
            for candidate in candidates {
                let mut errors = Vec::new();
                validate_resource_expr_structure(0, candidate, &mut errors);
                if !errors.is_empty()
                    || resource_has_invalid_identity_fields(candidate)
                    || !unique.insert(crate::canonical_json(candidate))
                {
                    return false;
                }
            }
            if let Some(selected) = selected {
                if candidates.get(*selected as usize) != input.selected.as_ref() {
                    return false;
                }
            } else if let Some(selected) = &input.selected
                && (input.assurance != ExecutionAssurance::Alternatives
                    || !candidates.contains(selected))
            {
                return false;
            }
        }
        _ => {}
    }
    match input.role {
        ExecutionInputRole::ExplicitInvocation => !matches!(
            input.selector,
            ExecutionSelector::Environment { .. } | ExecutionSelector::Dependency { .. }
        ),
        ExecutionInputRole::UnexpectedSelected => {
            input.phase != ExecutionPhase::Main
                && (input.assurance != ExecutionAssurance::Exact || input.selected.is_some())
                && !matches!(
                    input.selector,
                    ExecutionSelector::InvocationPath | ExecutionSelector::Dependency { .. }
                )
        }
        ExecutionInputRole::DependencyRequest => {
            input.phase == ExecutionPhase::Import
                && matches!(input.selector, ExecutionSelector::Dependency { .. })
                && (matches!(
                    input.content,
                    ExecutionContent::Observed { .. } | ExecutionContent::Predicted { .. }
                ) || node.boundary.is_some())
        }
    }
}
