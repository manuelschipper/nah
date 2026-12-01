use super::{MatchReason, ProofStep, RelationEvaluator};
use crate::{PathPlatform, ResourceExpr, ResourceIdentity, Subject};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BindingSource {
    Declared,
    Observed,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub value: String,
    pub source: BindingSource,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub platform: PathPlatform,
    pub cwd: Option<Binding>,
    pub env: BTreeMap<String, Binding>,
}
impl Bindings {
    pub fn none(platform: PathPlatform) -> Self {
        Self {
            platform,
            cwd: None,
            env: BTreeMap::new(),
        }
    }
    /// Copy only supplied invocation context; never consult the current host.
    pub fn from_subject(subject: &Subject) -> Self {
        let (cwd, context) = match subject {
            Subject::Exec { cwd, context, .. }
            | Subject::Shell { cwd, context, .. }
            | Subject::Source { cwd, context, .. }
            | Subject::ToolCall { cwd, context, .. } => (cwd, context),
            Subject::Sql { .. } => return Self::none(PathPlatform::Posix),
        };
        let declared = |value: &String| Binding {
            value: value.clone(),
            source: BindingSource::Declared,
        };
        Self {
            platform: PathPlatform::Posix,
            cwd: cwd.as_ref().map(declared),
            env: context
                .env
                .iter()
                .map(|(name, value)| (name.clone(), declared(value)))
                .collect(),
        }
    }
}

impl RelationEvaluator<'_> {
    fn binding(&self, name: &str, cwd: bool) -> Result<&Binding, MatchReason> {
        if self.host
            && let Some(binding) = if cwd {
                self.bindings.cwd.as_ref()
            } else {
                self.bindings.env.get(name)
            }
        {
            return Ok(binding);
        }
        Err(MatchReason::Unbound {
            names: vec![name.to_string()],
        })
    }
    pub(super) fn bound_cwd(&self) -> Result<(&str, Vec<ProofStep>), MatchReason> {
        let (value, steps) = if let Some((value, steps)) = &self.local_cwd {
            (value.as_str(), steps.clone())
        } else {
            let binding = self.binding("cwd", true)?;
            (
                binding.value.as_str(),
                vec![ProofStep::Binding {
                    name: "cwd".into(),
                    source: binding.source.clone(),
                }],
            )
        };
        if !crate::is_absolute_path(value, self.bindings.platform) {
            return Err(MatchReason::Unbound {
                names: vec!["cwd".into()],
            });
        }
        Ok((value, steps))
    }
    /// Bound resource text uses explicit host bindings and records their sources.
    pub(super) fn bound_resource_text(
        &mut self,
        expr: &ResourceExpr,
        filesystem: bool,
    ) -> Result<(String, Vec<ProofStep>), MatchReason> {
        self.budget.charge(1, 0)?;
        match expr {
            ResourceExpr::Literal { value } => Ok((value.clone(), vec![])),
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Ok((path.clone(), vec![])),
            ResourceExpr::Environment { name } | ResourceExpr::Parameter { name }
                if matches!(expr, ResourceExpr::Environment { .. }) || name == "cwd" =>
            {
                let cwd = matches!(expr, ResourceExpr::Parameter { .. });
                let length = self.binding(name, cwd)?.value.len();
                self.budget.charge(length, length.saturating_mul(2))?;
                let binding = self.binding(name, cwd)?;
                Ok((
                    binding.value.clone(),
                    vec![ProofStep::Binding {
                        name: name.clone(),
                        source: binding.source.clone(),
                    }],
                ))
            }
            ResourceExpr::Parameter { name } => Err(MatchReason::Unbound {
                names: vec![name.clone()],
            }),
            ResourceExpr::Join { parts } => {
                let mut value = String::new();
                let mut proof = vec![];
                let mut error = None;
                for part in parts {
                    match self.bound_resource_text(part, filesystem) {
                        Ok((text, steps)) => {
                            if filesystem
                                && matches!(
                                    part,
                                    ResourceExpr::Concrete {
                                        identity: ResourceIdentity::FsPath { .. }
                                    }
                                )
                                && !value.is_empty()
                                && !value.ends_with('/')
                                && !text.starts_with('/')
                            {
                                value.push('/');
                            }
                            self.budget.charge(text.len(), text.len())?;
                            value.push_str(&text);
                            proof.extend(steps);
                        }
                        Err(reason) => {
                            error = Some(match (error.take(), reason) {
                                (
                                    Some(MatchReason::Unbound { mut names }),
                                    MatchReason::Unbound { names: other },
                                ) => {
                                    names.extend(other);
                                    names.sort();
                                    names.dedup();
                                    MatchReason::Unbound { names }
                                }
                                (Some(prior), _) => prior,
                                (None, reason) => reason,
                            });
                        }
                    }
                }
                if let Some(error) = error {
                    Err(error)
                } else {
                    Ok((value, proof))
                }
            }
            ResourceExpr::Unresolved { .. } => Err(MatchReason::UnresolvedFamily),
            _ => Err(MatchReason::UnsupportedShape),
        }
    }
    /// Relative filesystem paths require an absolute cwd and retain its proof.
    pub(super) fn bound_fs_path(
        &mut self,
        value: String,
        mut proof: Vec<ProofStep>,
    ) -> Result<(String, Vec<ProofStep>), MatchReason> {
        if value.is_empty() {
            return Err(MatchReason::InvalidInput);
        }
        let value = if crate::is_absolute_path(&value, self.bindings.platform) {
            value
        } else {
            let (cwd, steps) = self.bound_cwd()?;
            proof.extend(steps);
            format!("{cwd}/{value}")
        };
        self.budget
            .charge(value.len(), value.len().saturating_mul(2))?;
        Ok((crate::normalize_path(&value, self.bindings.platform), proof))
    }
}
