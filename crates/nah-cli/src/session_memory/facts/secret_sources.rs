use nah_proto::effect_annotation::{EffectAnnotation, PathLabel};
use nah_proto::effinterp_proto::{Effect, ResourceExpr, ResourceIdentity};
use nah_proto::labels::Sensitivity;

use super::{CallFacts, MIN_SECRET_VALUE_BYTES, World};

impl CallFacts {
    /// An environment read with a wildcard records a secret source without
    /// recording any variable value.
    pub(super) fn record_secret_environment_read(
        &mut self,
        index: usize,
        effect: &Effect,
        world: &dyn World,
    ) {
        if let Some(name) = secret_environment(&effect.resource) {
            self.secret_sources.push(index);
            if name != "*"
                && let Some(value) = world.env(&name)
                && value.len() >= MIN_SECRET_VALUE_BYTES
            {
                self.secret_values.push(value);
            }
        }
    }
}

/// A file read is a secret source only where its plan annotation resolved a
/// sensitive path label.
pub(super) fn reads_secret_file(annotation: Option<&EffectAnnotation>) -> bool {
    matches!(
        annotation.map(|annotation| &annotation.path),
        Some(Some(PathLabel::Resolved {
            sensitivity: Sensitivity::EnvironmentSecret
                | Sensitivity::CredentialSecret
                | Sensitivity::KeyMaterial,
            ..
        }))
    )
}

/// The variable an environment read can disclose a credential through: `*`
/// for every variable, or a name that says it holds one.
fn secret_environment(resource: &ResourceExpr) -> Option<String> {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name },
        } => {
            let upper = name.to_ascii_uppercase();
            ["KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL"]
                .iter()
                .any(|word| upper.contains(word))
                .then(|| name.clone())
        }
        ResourceExpr::Pattern { .. } => Some("*".into()),
        _ => None,
    }
}
