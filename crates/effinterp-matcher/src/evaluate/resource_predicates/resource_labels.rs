use effinterp_proto::{
    AttrValue, EffectId, EffectTarget, ResourceExpr, ResourceIdentity, ResourcePattern,
    resource_domain,
};

use crate::query::{
    LabelId, LabelResource, LabelSelection, LabelStatus, ObservationBinding, ObservedPathKind,
    PathKindStatus, ResourceVariant, SELECTION_SCHEMA_VERSION, SelectionLabelResource,
    SelectionTarget, Truth, Unknown,
};

use super::Evaluator;

impl Evaluator<'_> {
    /// Resource labels on concrete identities come from the named observation.
    /// For selections without one, the query schema determines whether to ask the provider.
    pub(super) fn resource_label(
        &self,
        label: &LabelId,
        observation: &ObservationBinding,
        target: EffectTarget<'_>,
        effect: Option<&EffectId>,
    ) -> Truth {
        match target.resource {
            ResourceExpr::Concrete { identity } => match self.label_provider.labels(
                observation,
                LabelResource {
                    realm: target.realm,
                    identity,
                    selection: LabelSelection::Direct,
                    effect,
                },
            ) {
                LabelStatus::Known(labels) => labels.contains(label).into(),
                LabelStatus::Unknown => {
                    Truth::Unknown(vec![Unknown::LabelObservationUnavailable {
                        observation: observation.clone(),
                    }])
                }
            },
            resource => {
                match self.selection_label(
                    label,
                    observation,
                    target,
                    LabelSelection::Direct,
                    effect,
                ) {
                    Some(truth) => truth,
                    None => match resource_domain(resource) {
                        Some(domain) if domain != "filesystem" => Truth::False,
                        _ => Truth::Unknown(vec![Unknown::ResourceIdentityUnavailable {
                            variant: ResourceVariant::FsPath,
                        }]),
                    },
                }
            }
        }
    }

    /// An inherited resource label includes the filesystem selection's ancestor directories.
    pub(super) fn inherited_resource_label(
        &self,
        label: &LabelId,
        observation: &ObservationBinding,
        target: EffectTarget<'_>,
        effect: Option<&EffectId>,
    ) -> Truth {
        match target.resource {
            ResourceExpr::Concrete {
                identity: identity @ ResourceIdentity::FsPath { .. },
            } => match self.label_provider.labels(
                observation,
                LabelResource {
                    realm: target.realm,
                    identity,
                    selection: LabelSelection::ResourceOrAncestorDirectory,
                    effect,
                },
            ) {
                LabelStatus::Known(labels) => labels.contains(label).into(),
                LabelStatus::Unknown => {
                    Truth::Unknown(vec![Unknown::LabelObservationUnavailable {
                        observation: observation.clone(),
                    }])
                }
            },
            ResourceExpr::Concrete { .. } => Truth::False,
            resource => match self.selection_label(
                label,
                observation,
                target,
                LabelSelection::ResourceOrAncestorDirectory,
                effect,
            ) {
                Some(truth) => truth,
                None => match resource_domain(resource) {
                    Some(domain) if domain != "filesystem" => Truth::False,
                    _ => Truth::Unknown(vec![Unknown::ResourceIdentityUnavailable {
                        variant: ResourceVariant::FsPath,
                    }]),
                },
            },
        }
    }

    /// A Git tree path label requires a concrete repository and a string path attribute.
    pub(super) fn git_tree_path_label(
        &self,
        label: &LabelId,
        observation: &ObservationBinding,
        target: EffectTarget<'_>,
        effect: Option<&EffectId>,
    ) -> Truth {
        match target.resource {
            ResourceExpr::Concrete {
                identity: repository @ ResourceIdentity::GitRepository { .. },
            } => match target.attributes.get("path") {
                Some(AttrValue::String(path)) => label_truth(
                    label,
                    observation,
                    self.label_provider.selection_labels(
                        observation,
                        SelectionLabelResource {
                            realm: target.realm,
                            target: SelectionTarget::GitTreePath { repository, path },
                            selection: LabelSelection::Direct,
                            effect,
                        },
                    ),
                ),
                Some(_) => Truth::False,
                None => Truth::Unknown(vec![Unknown::AttributeAbsent {
                    name: "path".into(),
                }]),
            },
            ResourceExpr::Concrete { .. } => Truth::False,
            resource => match resource_domain(resource) {
                Some(domain) if domain != "git" => Truth::False,
                _ => Truth::Unknown(vec![Unknown::GitRepositoryUnavailable]),
            },
        }
    }

    /// An observed path kind uses the provider for concrete paths and path patterns.
    pub(super) fn observed_path_kind(
        &self,
        kind: &ObservedPathKind,
        observation: &ObservationBinding,
        target: EffectTarget<'_>,
    ) -> Truth {
        match target.resource {
            path @ (ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { .. },
            }
            | ResourceExpr::Pattern {
                pattern: ResourcePattern::FsPath { .. },
            }) => match self
                .label_provider
                .path_kind(observation, target.realm, path)
            {
                PathKindStatus::Known(actual) => (actual == Some(*kind)).into(),
                PathKindStatus::Unknown => {
                    Truth::Unknown(vec![Unknown::LabelObservationUnavailable {
                        observation: observation.clone(),
                    }])
                }
            },
            ResourceExpr::Concrete { .. } => Truth::False,
            resource => match resource_domain(resource) {
                Some(domain) if domain != "filesystem" => Truth::False,
                _ => Truth::Unknown(vec![Unknown::ResourceIdentityUnavailable {
                    variant: ResourceVariant::FsPath,
                }]),
            },
        }
    }

    /// A schema-4 label on a selection that names no single concrete
    /// identity, answered by the provider for the typed selection. `None`
    /// leaves the schema-3 meaning in place.
    fn selection_label(
        &self,
        label: &LabelId,
        observation: &ObservationBinding,
        target: EffectTarget<'_>,
        selection: LabelSelection,
        effect: Option<&EffectId>,
    ) -> Option<Truth> {
        if self.schema_version.get() < SELECTION_SCHEMA_VERSION {
            return None;
        }
        let selected = match target.resource {
            resource @ (ResourceExpr::Pattern {
                pattern: ResourcePattern::FsPath { .. },
            }
            | ResourceExpr::Union { .. })
                if resource_domain(resource) == Some("filesystem") =>
            {
                SelectionTarget::Filesystem(resource)
            }
            ResourceExpr::Pattern {
                pattern: ResourcePattern::EnvironmentVariable { name_glob },
            } if name_glob == "*" && selection == LabelSelection::Direct => {
                SelectionTarget::EnvironmentAll
            }
            _ => return None,
        };
        Some(label_truth(
            label,
            observation,
            self.label_provider.selection_labels(
                observation,
                SelectionLabelResource {
                    realm: target.realm,
                    target: selected,
                    selection,
                    effect,
                },
            ),
        ))
    }
}

fn label_truth(label: &LabelId, observation: &ObservationBinding, status: LabelStatus) -> Truth {
    match status {
        LabelStatus::Known(labels) => labels.contains(label).into(),
        LabelStatus::Unknown => Truth::Unknown(vec![Unknown::LabelObservationUnavailable {
            observation: observation.clone(),
        }]),
    }
}
