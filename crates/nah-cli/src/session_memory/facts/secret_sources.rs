use nah_proto::effect_annotation::{EffectAnnotation, PathLabel};
use nah_proto::effinterp_proto::{Effect, ResourceExpr, ResourceIdentity, ResourcePattern};
use nah_proto::labels::Sensitivity;
use nah_proto::labels::credential_name::is_credential_shaped_name;

use super::{CallFacts, MIN_SECRET_VALUE_BYTES, World};

impl CallFacts {
    /// Records an environment read that may disclose a credential, along with
    /// each named credential variable's value when long enough to track. A
    /// pattern read records a secret source without recording any variable
    /// value.
    pub(super) fn record_secret_environment_read(
        &mut self,
        index: usize,
        effect: &Effect,
        world: &dyn World,
    ) {
        let mut discloses_secret = false;
        let mut secret_names = Vec::new();
        collect_secret_environment_names(
            &effect.resource,
            &mut discloses_secret,
            &mut secret_names,
        );
        if discloses_secret {
            self.secret_sources.push(index);
            for name in secret_names {
                if let Some(value) = world.env(name)
                    && value.len() >= MIN_SECRET_VALUE_BYTES
                    && !self.secret_values.contains(&value)
                {
                    self.secret_values.push(value);
                }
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
                | Sensitivity::KeyMaterial
                | Sensitivity::NahSigningKey,
            ..
        }))
    )
}

/// Collects credential-shaped environment variable names from `resource` using
/// the shared credential-name classifier, and marks `discloses_secret` when the
/// read reaches a credential variable or a pattern over the environment.
fn collect_secret_environment_names<'a>(
    resource: &'a ResourceExpr,
    discloses_secret: &mut bool,
    secret_names: &mut Vec<&'a str>,
) {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name },
        } if is_credential_shaped_name(name) => {
            *discloses_secret = true;
            if !secret_names.contains(&name.as_str()) {
                secret_names.push(name);
            }
        }
        ResourceExpr::Pattern {
            pattern: ResourcePattern::EnvironmentVariable { .. },
        } => {
            *discloses_secret = true;
        }
        ResourceExpr::Union { alternatives } => {
            for alternative in alternatives {
                collect_secret_environment_names(alternative, discloses_secret, secret_names);
            }
        }
        _ => {}
    }
}
