mod resource_labels;

use effinterp_proto::{
    ArtifactReference, AttrValue, Bindings, EffectId, EffectTarget, ExecutionNodeRef,
    KubernetesNamespace, Match, MatchReason, ResourceExpr, ResourceFamily, ResourceIdentity,
    resource_domain,
};

use crate::query::{
    KubernetesNamespacePredicate, Projection, Refusal, ResourceField, ResourcePredicate,
    ResourceVariant, SelectionShape, TextPredicate, Truth, Unknown,
};
use crate::render;

use super::Evaluator;

impl Evaluator<'_> {
    /// A resource predicate uses execution bindings for typed relations.
    /// Rendered text is available through its own predicate.
    pub(super) fn match_resource_predicate(
        &self,
        predicate: &ResourcePredicate,
        target: EffectTarget<'_>,
        execution: Option<ExecutionNodeRef>,
        bindings: Option<&Bindings>,
        effect: Option<&EffectId>,
        depth: usize,
    ) -> Result<Truth, Refusal> {
        if depth > self.limits.max_resource_depth {
            return Err(Refusal::WorkLimit);
        }
        Ok(match predicate {
            ResourcePredicate::Any => Truth::True,
            ResourcePredicate::All { predicates } => {
                let mut truth = Truth::True;
                for predicate in predicates {
                    truth = truth.and(|| {
                        self.match_resource_predicate(
                            predicate,
                            target,
                            execution,
                            bindings,
                            effect,
                            depth + 1,
                        )
                    })?;
                }
                truth
            }
            ResourcePredicate::AnyOf { predicates } => {
                let mut truth = Truth::False;
                for predicate in predicates {
                    truth = truth.or(|| {
                        self.match_resource_predicate(
                            predicate,
                            target,
                            execution,
                            bindings,
                            effect,
                            depth + 1,
                        )
                    })?;
                }
                truth
            }
            ResourcePredicate::Not { predicate } => self
                .match_resource_predicate(
                    predicate,
                    target,
                    execution,
                    bindings,
                    effect,
                    depth + 1,
                )?
                .not(),
            ResourcePredicate::Rendered { projection, text } => text
                .matches(&match projection {
                    Projection::RealmScoped => {
                        render::rendered_resource_in_realm(target.realm, target.resource)
                    }
                    Projection::Resource => render::rendered_resource(target.resource),
                })
                .into(),
            ResourcePredicate::Relation(query) => match bindings {
                None => Truth::Unknown(vec![Unknown::BindingsUnavailable { execution }]),
                Some(bindings) => match query.evaluate(target, bindings) {
                    Match::Satisfied { .. } => Truth::True,
                    Match::NotSatisfied => Truth::False,
                    Match::Indeterminate {
                        reason: MatchReason::Limit,
                    } => return Err(Refusal::WorkLimit),
                    Match::Indeterminate {
                        reason: MatchReason::InvalidInput,
                    } => return Err(Refusal::InvalidInput("resource relation")),
                    Match::Indeterminate { reason } => {
                        Truth::Unknown(vec![Unknown::Relation(reason)])
                    }
                },
            },
            ResourcePredicate::Family { family } => resource_family(target.resource, family),
            ResourcePredicate::Variant { variant } => resource_variant(target.resource, variant),
            ResourcePredicate::Label { label, observation } => {
                self.resource_label(label, observation, target, effect)
            }
            ResourcePredicate::InheritedLabel { label, observation } => {
                self.inherited_resource_label(label, observation, target, effect)
            }
            ResourcePredicate::GitTreePathLabel { label, observation } => {
                self.git_tree_path_label(label, observation, target, effect)
            }
            ResourcePredicate::ObservedPath { kind, observation } => {
                self.observed_path_kind(kind, observation, target)
            }
            ResourcePredicate::StorageVolume { manager, name } => {
                match identity(target.resource, &ResourceVariant::StorageVolume) {
                    Err(truth) => truth,
                    Ok(ResourceIdentity::StorageVolume {
                        manager: actual_manager,
                        name: actual_name,
                    }) => optional_text(
                        manager.as_ref(),
                        Some(actual_manager),
                        ResourceField::StorageManager,
                    )
                    .and(|| {
                        Ok(optional_text(
                            name.as_ref(),
                            Some(actual_name),
                            ResourceField::StorageName,
                        ))
                    })?,
                    Ok(_) => unreachable!("resource variant checked"),
                }
            }
            ResourcePredicate::KubernetesResource {
                namespace,
                selection,
            } => match identity(target.resource, &ResourceVariant::KubernetesResource) {
                Err(truth) => truth,
                Ok(ResourceIdentity::KubernetesResource {
                    namespace: actual, ..
                }) => {
                    let namespace = match (namespace, actual) {
                        (None, _) => Truth::True,
                        (
                            Some(KubernetesNamespacePredicate::Cluster),
                            KubernetesNamespace::Cluster,
                        ) => Truth::True,
                        (
                            Some(KubernetesNamespacePredicate::Namespaced),
                            KubernetesNamespace::Namespaced { .. },
                        ) => Truth::True,
                        (Some(_), KubernetesNamespace::Unknown { .. }) => {
                            Truth::Unknown(vec![Unknown::ResourceFieldUnavailable {
                                field: ResourceField::KubernetesNamespace,
                            }])
                        }
                        (Some(_), _) => Truth::False,
                    };
                    namespace.and(|| match selection {
                        None => Ok(Truth::True),
                        Some(shape) => Ok(selection_shape(target, *shape, true)),
                    })?
                }
                Ok(_) => unreachable!("resource variant checked"),
            },
            ResourcePredicate::ManagedInfrastructure { whole_stack } => {
                match identity(target.resource, &ResourceVariant::ManagedInfrastructure) {
                    Err(truth) => truth,
                    Ok(_) => match target.attributes.get("whole_stack") {
                        Some(AttrValue::Bool(actual)) => (*actual == *whole_stack).into(),
                        Some(_) => Truth::False,
                        None => Truth::Unknown(vec![Unknown::ResourceFieldUnavailable {
                            field: ResourceField::ManagedWholeStack,
                        }]),
                    },
                }
            }
            ResourcePredicate::CloudResource {
                provider,
                service,
                kind,
            } => match identity(target.resource, &ResourceVariant::CloudResource) {
                Err(truth) => truth,
                Ok(ResourceIdentity::CloudResource {
                    provider: actual_provider,
                    service: actual_service,
                    kind: actual_kind,
                    ..
                }) => optional_text(
                    provider.as_ref(),
                    actual_provider.as_deref(),
                    ResourceField::CloudProvider,
                )
                .and(|| {
                    Ok(optional_text(
                        service.as_ref(),
                        Some(actual_service),
                        ResourceField::CloudService,
                    ))
                })?
                .and(|| {
                    Ok(optional_text(
                        kind.as_ref(),
                        Some(actual_kind),
                        ResourceField::CloudKind,
                    ))
                })?,
                Ok(_) => unreachable!("resource variant checked"),
            },
            ResourcePredicate::Selection { shape } => selection_shape(target, *shape, false),
        })
    }
}

impl ResourceVariant {
    fn matches(&self, identity: &ResourceIdentity) -> bool {
        match (self, identity) {
            (Self::Artifact, ResourceIdentity::Artifact { .. })
            | (Self::ServiceUnit, ResourceIdentity::ServiceUnit { .. })
            | (Self::StorageVolume, ResourceIdentity::StorageVolume { .. })
            | (Self::HostSystem, ResourceIdentity::HostSystem { .. })
            | (Self::FsPath, ResourceIdentity::FsPath { .. })
            | (Self::Container, ResourceIdentity::Container { .. })
            | (Self::KubernetesResource, ResourceIdentity::KubernetesResource { .. })
            | (Self::ManagedInfrastructure, ResourceIdentity::ManagedInfrastructure { .. })
            | (Self::ObjectStore, ResourceIdentity::ObjectStore { .. })
            | (Self::CloudResource, ResourceIdentity::CloudResource { .. }) => true,
            (
                Self::CredentialStore { provider },
                ResourceIdentity::CredentialStore {
                    provider: actual, ..
                },
            ) => provider == actual,
            (
                Self::EnvironmentVariable { name },
                ResourceIdentity::EnvironmentVariable { name: actual },
            ) => name == actual,
            _ => false,
        }
    }

    fn domain(&self) -> &'static str {
        match self {
            Self::Artifact => "artifact",
            Self::ServiceUnit | Self::StorageVolume | Self::HostSystem => "system",
            Self::FsPath => "filesystem",
            Self::CredentialStore { .. } => "credential",
            Self::EnvironmentVariable { .. } => "environment",
            Self::Container | Self::KubernetesResource => "container",
            Self::ManagedInfrastructure | Self::CloudResource => "cloud",
            Self::ObjectStore => "object",
        }
    }
}

fn resource_family(resource: &ResourceExpr, family: &str) -> Truth {
    let expected = ResourceFamily::new(family);
    match resource {
        ResourceExpr::Concrete { identity } => {
            (effinterp_proto::identity_family(identity) == family).into()
        }
        ResourceExpr::Pattern { pattern } => (pattern.family().0.as_ref() == family).into(),
        ResourceExpr::Unresolved { family: actual } => (actual.0.as_ref() == family).into(),
        ResourceExpr::Union { alternatives } if !alternatives.is_empty() => {
            let mut readings = alternatives
                .iter()
                .map(|member| resource_family(member, family));
            let first = readings.next().expect("nonempty resource union");
            if readings.all(|reading| reading == first) {
                first
            } else {
                Truth::Unknown(vec![Unknown::ResourceFamilyUnavailable])
            }
        }
        resource => match (expected.domain(), resource_domain(resource)) {
            (Some(expected), Some(actual)) if actual != expected => Truth::False,
            _ => Truth::Unknown(vec![Unknown::ResourceFamilyUnavailable]),
        },
    }
}

/// Whether `resource` is of `variant`. A union of concrete identities, such
/// as the two profile files PowerShell's `$PROFILE` names, is of a variant
/// when every alternative is, and of none when no alternative is, whichever
/// alternative it turns out to be.
fn resource_variant(resource: &ResourceExpr, variant: &ResourceVariant) -> Truth {
    if let ResourceExpr::Union { alternatives } = resource {
        let identities = alternatives
            .iter()
            .map(|alternative| match alternative {
                ResourceExpr::Concrete { identity } => Some(variant.matches(identity)),
                _ => None,
            })
            .collect::<Option<Vec<_>>>();
        if let Some(identities) = identities.filter(|identities| !identities.is_empty()) {
            if identities.iter().all(|matches| *matches) {
                return Truth::True;
            }
            if identities.iter().all(|matches| !matches) {
                return Truth::False;
            }
        }
    }
    identity(resource, variant).map_or_else(|truth| truth, |_| Truth::True)
}

fn identity<'a>(
    resource: &'a ResourceExpr,
    variant: &ResourceVariant,
) -> Result<&'a ResourceIdentity, Truth> {
    match resource {
        ResourceExpr::Concrete { identity } if variant.matches(identity) => Ok(identity),
        ResourceExpr::Concrete { .. } => Err(Truth::False),
        resource => match resource_domain(resource) {
            Some(domain) if domain != variant.domain() => Err(Truth::False),
            _ => Err(Truth::Unknown(vec![Unknown::ResourceIdentityUnavailable {
                variant: variant.clone(),
            }])),
        },
    }
}

fn optional_text(
    predicate: Option<&TextPredicate>,
    value: Option<&str>,
    field: ResourceField,
) -> Truth {
    match (predicate, value) {
        (None, _) => Truth::True,
        (Some(predicate), Some(value)) => predicate.matches(value).into(),
        (Some(_), None) => Truth::Unknown(vec![Unknown::ResourceFieldUnavailable { field }]),
    }
}

fn selection_shape(target: EffectTarget<'_>, expected: SelectionShape, required: bool) -> Truth {
    if let Some(value) = target.attributes.get("selection") {
        return match value {
            AttrValue::String(value) => {
                let actual = match value.as_str() {
                    "named" => Some(SelectionShape::NamedSet),
                    "pattern" => Some(SelectionShape::Pattern),
                    "whole" => Some(SelectionShape::Whole),
                    _ => None,
                };
                (actual == Some(expected)).into()
            }
            _ => Truth::False,
        };
    }
    match target.resource {
        ResourceExpr::Pattern { .. } => (expected == SelectionShape::Pattern).into(),
        ResourceExpr::Union { alternatives }
            if !alternatives.is_empty()
                && alternatives.iter().all(|alternative| {
                    matches!(
                        alternative,
                        ResourceExpr::Pattern {
                            pattern: effinterp_proto::ResourcePattern::FsPath { .. },
                        }
                    )
                }) =>
        {
            (expected == SelectionShape::Pattern).into()
        }
        ResourceExpr::Union { alternatives }
            if !alternatives.is_empty()
                && alternatives
                    .iter()
                    .all(|alternative| matches!(alternative, ResourceExpr::Concrete { .. })) =>
        {
            (expected == SelectionShape::NamedSet).into()
        }
        ResourceExpr::Concrete {
            identity: ResourceIdentity::Artifact { reference, .. },
        } if matches!(reference.as_ref(), ArtifactReference::Whole {}) => {
            (expected == SelectionShape::Whole).into()
        }
        ResourceExpr::Concrete { .. } if required => {
            Truth::Unknown(vec![Unknown::ResourceFieldUnavailable {
                field: ResourceField::KubernetesSelection,
            }])
        }
        ResourceExpr::Concrete { .. } => Truth::False,
        _ => Truth::Unknown(vec![Unknown::SelectionShapeUnavailable]),
    }
}
