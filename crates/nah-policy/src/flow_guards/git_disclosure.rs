//! Git contents and staging selectors for paths carrying a sensitivity label.

use effinterp_matcher::Selector;
use nah_proto::effinterp_proto::ExecutionAssurance;
use nah_proto::labels::Sensitivity;

use crate::shared_queries::{present_attr, string_attr};

use super::{flow_effect_selector, sensitivity_label};

/// A Git read, by a launch that names its program, that discloses the
/// contents of a tree path carrying `label`.
pub(crate) fn git_contents(label: Sensitivity) -> Selector {
    let mut read = flow_effect_selector(
        "git.read",
        vec![
            present_attr("disclosure"),
            string_attr("disclosure", "contents"),
        ],
    );
    read.resource = sensitivity_label(label);
    read.execution_assurance = Some(ExecutionAssurance::Named);
    read
}

/// A Git read, by a launch that names its program, that stages the contents
/// of a selection carrying `label` into the object store, as `git add` does with what its pathspec
/// selects and a commit with what `-a` or its pathspecs take.
pub(crate) fn git_staged(label: Sensitivity) -> Selector {
    let (key, purpose) = nah_proto::observation::GIT_STAGING_PURPOSE;
    let mut read = flow_effect_selector(
        "git.read",
        vec![present_attr(key), string_attr(key, purpose)],
    );
    read.resource = sensitivity_label(label);
    read.execution_assurance = Some(ExecutionAssurance::Named);
    read
}
