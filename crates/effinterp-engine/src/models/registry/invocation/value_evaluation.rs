//! Evaluation of declared values as words, resource expressions or literals.

use effinterp_model_schema::{UrlComponent, ValueDeclaration};
use effinterp_proto::ResourceExpr;

use crate::models::args::{basename, dirname};
use crate::nest::word_resource;
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::ParsedInvocation;

impl ParsedInvocation {
    /// Value evaluation keeps symbolic word parts. Cwd is available as a resource expression.
    pub(in crate::models::registry) fn evaluate_value_word(
        &self,
        declaration: &ValueDeclaration,
        current: Option<&Word>,
    ) -> Option<Word> {
        match declaration {
            ValueDeclaration::Current => current.cloned(),
            ValueDeclaration::LastOperand => self.operands.last().map(|(_, word)| word.clone()),
            ValueDeclaration::Argument { index } => self.argv.get(*index as usize).cloned(),
            ValueDeclaration::Positional { name } => self
                .captures
                .get(name)
                .and_then(|values| values.first())
                .map(|(_, word)| word.clone()),
            ValueDeclaration::FlagValue { flags } => self.value(flags).cloned(),
            ValueDeclaration::Literal { value } => Some(Word::literal(value.clone())),
            ValueDeclaration::Cwd => None,
            ValueDeclaration::Environment { name } => {
                Some(Word::new(vec![WordPart::Env(name.clone())]))
            }
            ValueDeclaration::EnvOrDefault { name, .. } => {
                Some(match self.effective_environment(name) {
                    Some(ResourceExpr::Literal { value }) => Word::literal(value),
                    _ => Word::new(vec![WordPart::Env(name.clone())]),
                })
            }
            ValueDeclaration::UrlComponent { value, component } => {
                let word = self.evaluate_value_word(value, current)?;
                Some(
                    word.as_literal()
                        .and_then(|literal| url_component(literal, *component))
                        .map(Word::literal)
                        .unwrap_or_else(|| Word::new(vec![WordPart::Unknown])),
                )
            }
            ValueDeclaration::EnvironmentDefault { name, default } => {
                Some(self.environment_word(name, default))
            }
            ValueDeclaration::EnvironmentOr { name, default } => {
                match self.supplied_environment(name) {
                    Some(None) => self.evaluate_value_word(default, current),
                    Some(Some(ResourceExpr::Literal { value })) => Some(Word::literal(value)),
                    Some(Some(ResourceExpr::Environment { name })) => {
                        Some(Word::new(vec![WordPart::Env(name)]))
                    }
                    Some(Some(_)) | None => Some(Word::new(vec![WordPart::Unknown])),
                }
            }
            ValueDeclaration::Basename { value } => {
                let value = self.evaluate_value_word(value, current)?;
                Some(match value.as_literal() {
                    Some(value) => Word::literal(basename(value)),
                    None => Word::new(vec![WordPart::Unknown]),
                })
            }
            ValueDeclaration::Dirname { value } => {
                let value = self.evaluate_value_word(value, current)?;
                Some(match value.as_literal() {
                    Some(value) => Word::literal(dirname(value)),
                    None => Word::new(vec![WordPart::Unknown]),
                })
            }
            ValueDeclaration::TemporaryName { value } => {
                let mut value = self.evaluate_value_word(value, current)?;
                // A template can spell the randomized suffix after a
                // directory prefix whose value is symbolic.
                let Some(WordPart::Literal(template)) = value.parts.pop() else {
                    return Some(Word::new(vec![WordPart::Unknown]));
                };
                let mut pattern = String::new();
                let mut xs = false;
                for character in template.chars() {
                    if character == 'X' {
                        if !xs {
                            pattern.push('*');
                        }
                        xs = true;
                    } else {
                        pattern.push(character);
                        xs = false;
                    }
                }
                value.parts.push(WordPart::Glob(pattern));
                Some(value)
            }
            ValueDeclaration::FileStem { value } | ValueDeclaration::Stem { value } => {
                let value = self.evaluate_value_word(value, current)?;
                Some(match value.as_literal() {
                    Some(value) => Word::literal(file_stem(value)),
                    None => Word::new(vec![WordPart::Unknown]),
                })
            }
            ValueDeclaration::GlobParent { value } => {
                let value = self.evaluate_value_word(value, current)?;
                Some(match value.as_literal() {
                    Some(value) => Word::literal(glob_parent(value)),
                    None => Word::new(vec![WordPart::Unknown]),
                })
            }
            ValueDeclaration::BeforeDelimiter { value, delimiter } => {
                let value = self.evaluate_value_word(value, current)?;
                Some(match value.as_literal() {
                    Some(value) => {
                        let head = value.split_once(delimiter).map_or(value, |(head, _)| head);
                        if head.is_empty() {
                            Word::new(vec![WordPart::Unknown])
                        } else {
                            Word::literal(head)
                        }
                    }
                    None => Word::new(vec![WordPart::Unknown]),
                })
            }
            ValueDeclaration::RepositoryHost { value, default } => {
                let Some(value) = self.evaluate_value_word(value, current) else {
                    return self.evaluate_value_word(default, current);
                };
                Some(match value.as_literal() {
                    Some(value) => match repository_host(value) {
                        RepositoryHost::Host(host) => Word::literal(host),
                        RepositoryHost::Default => {
                            return self.evaluate_value_word(default, current);
                        }
                        RepositoryHost::Unresolved => Word::new(vec![WordPart::Unknown]),
                    },
                    None => Word::new(vec![WordPart::Unknown]),
                })
            }
            ValueDeclaration::Join { parts, separator } => {
                let words = parts
                    .iter()
                    .map(|part| self.evaluate_value_word(part, current))
                    .collect::<Option<Vec<_>>>()?;
                if words.iter().all(|word| word.as_literal().is_some()) {
                    Some(Word::literal(
                        words
                            .iter()
                            .map(|word| word.as_literal().unwrap())
                            .collect::<Vec<_>>()
                            .join(separator),
                    ))
                } else {
                    let mut combined = Vec::new();
                    for (index, word) in words.into_iter().enumerate() {
                        if index > 0 {
                            combined.push(WordPart::Literal(separator.clone()));
                        }
                        combined.extend(word.parts);
                    }
                    Some(Word::new(combined))
                }
            }
            ValueDeclaration::Property { .. } => Some(Word::new(vec![WordPart::Unknown])),
        }
    }

    /// Resource expressions preserve cwd, properties and environment alternatives.
    pub(super) fn evaluate_value_expr(
        &self,
        declaration: &ValueDeclaration,
        current: Option<&Word>,
        cwd: Option<ResourceExpr>,
    ) -> ResourceExpr {
        match declaration {
            ValueDeclaration::EnvOrDefault { name, default } => {
                match self.effective_environment(name) {
                    Some(value @ ResourceExpr::Literal { .. }) => value,
                    _ => ResourceExpr::Union {
                        alternatives: vec![
                            ResourceExpr::Environment { name: name.clone() },
                            ResourceExpr::Literal {
                                value: default.clone(),
                            },
                        ],
                    },
                }
            }
            ValueDeclaration::Cwd => cwd.unwrap_or(ResourceExpr::Parameter {
                name: "cwd".to_string(),
            }),
            ValueDeclaration::Environment { name } => {
                ResourceExpr::Environment { name: name.clone() }
            }
            ValueDeclaration::EnvironmentDefault { name, default } => {
                self.environment_expr(name, default)
            }
            ValueDeclaration::Property { base, name } => ResourceExpr::Property {
                base: Box::new(self.evaluate_value_expr(base, current, cwd)),
                name: name.clone(),
            },
            ValueDeclaration::Join { parts, .. } => ResourceExpr::Join {
                parts: parts
                    .iter()
                    .map(|part| self.evaluate_value_expr(part, current, cwd.clone()))
                    .collect(),
            },
            _ => self
                .evaluate_value_word(declaration, current)
                .map(|word| word_resource(&word))
                .unwrap_or(unresolved_resource("unknown")),
        }
    }

    /// A value declaration must resolve to a fully literal word to supply text.
    pub(super) fn literal_value(
        &self,
        value: &ValueDeclaration,
        current: Option<&Word>,
    ) -> Option<String> {
        self.evaluate_value_word(value, current)?
            .as_literal()
            .map(str::to_string)
    }
}

fn file_stem(path: &str) -> &str {
    let filename = basename(path);
    filename
        .rsplit_once('.')
        .filter(|(stem, _)| !stem.is_empty())
        .map_or(filename, |(stem, _)| stem)
}

/// Leading path segments before the first one with glob syntax, or `.` when
/// the glob starts matching at its first segment.
fn glob_parent(pattern: &str) -> &str {
    let Some(glob) = pattern.find(['*', '?', '[', '{']) else {
        return pattern;
    };
    match pattern[..glob].rfind('/') {
        Some(0) => "/",
        Some(end) => &pattern[..end],
        None => ".",
    }
}

enum RepositoryHost<'a> {
    Host(&'a str),
    Default,
    Unresolved,
}

/// A repository host defaults for `OWNER/REPO` and is explicit for `HOST/OWNER/REPO`.
fn repository_host(value: &str) -> RepositoryHost<'_> {
    let parts = value.split('/').collect::<Vec<_>>();
    match parts.as_slice() {
        [owner, name] if !owner.is_empty() && !name.is_empty() => RepositoryHost::Default,
        [host, owner, name] if !host.is_empty() && !owner.is_empty() && !name.is_empty() => {
            RepositoryHost::Host(host)
        }
        _ => RepositoryHost::Unresolved,
    }
}

fn url_component(value: &str, component: UrlComponent) -> Option<String> {
    let (scheme, authority, path) = if let Some((scheme, rest)) = value.split_once("://") {
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        (Some(scheme), Some(host), path)
    } else if let Some((host, path)) = value
        .strip_prefix("git@")
        .and_then(|value| value.split_once(':'))
    {
        (None, Some(host), path)
    } else if value.split('/').count() >= 3 {
        let (host, path) = value.split_once('/')?;
        (None, Some(host), path)
    } else {
        (None, None, value)
    };
    let (host, port) = authority
        .map(|authority| {
            authority
                .split_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)))
        })
        .unwrap_or(("", None));
    let mut parts = path.split('/');
    let owner = parts.next();
    let name = parts.next();
    let selected = match component {
        UrlComponent::Scheme => scheme.map(str::to_string),
        UrlComponent::Host => authority.map(|_| host.to_string()),
        UrlComponent::Port => port.map(str::to_string),
        UrlComponent::Owner => owner.map(str::to_string),
        UrlComponent::Name => {
            name.map(|name| name.strip_suffix(".git").unwrap_or(name).to_string())
        }
        UrlComponent::Repository => owner
            .zip(name)
            .map(|(owner, name)| format!("{owner}/{name}")),
        UrlComponent::Path => (!path.is_empty()).then(|| format!("/{path}")),
    };
    selected.filter(|value| !value.is_empty())
}
