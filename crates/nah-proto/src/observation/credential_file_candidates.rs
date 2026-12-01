use super::ObservationFact;
use super::observation_query::ObservationQuery;
use super::observation_value::{ObservationValue, Observed};
use super::path_observation::PathKind;
use crate::ctx::AbsolutePath;
use std::collections::{BTreeMap, BTreeSet};

/// The files a credential observation may read. Only normal files, or
/// the targets of links whose identity was observed, supply content. Spend
/// the per-invocation file budget on concrete reads before broad selections.
pub fn credential_file_candidates<'a>(
    facts: &'a [ObservationFact],
    paths: &BTreeSet<String>,
    files: &'a BTreeSet<AbsolutePath>,
    platform: crate::ctx::Platform,
) -> Vec<(
    &'a AbsolutePath,
    crate::labels::credential_file::CredentialFile,
)> {
    use crate::labels::credential_file::CredentialFile;
    const MAX_FILES: usize = 128;
    let mut named: BTreeSet<_> = files.iter().collect();
    let mut selected = BTreeSet::new();
    let mut case_rules = BTreeMap::new();
    for fact in facts {
        match (fact.query(), fact.value()) {
            (
                ObservationQuery::Path { requested, .. },
                ObservationValue::Path {
                    observed: Observed::Ok { value },
                },
            ) if paths.contains(requested) => {
                if value.kind() == PathKind::File || value.target_kind() == Some(PathKind::File) {
                    named.insert(value.resolved());
                    named.extend(value.realpath());
                    for path in std::iter::once(value.resolved()).chain(value.realpath()) {
                        case_rules.insert(path, value.folds_case());
                    }
                }
                if let Some(descendants) = value.descendants() {
                    selected.extend(descendants.paths());
                    selected.extend(descendants.links().iter().map(|(_, target)| target));
                }
            }
            (
                ObservationQuery::GitRead { selection, .. },
                ObservationValue::GitRead {
                    observed: Observed::Ok { value },
                },
            ) if selection.kind.takes_worktree_files() => selected.extend(value),
            _ => {}
        }
    }
    named
        .iter()
        .chain(selected.difference(&named))
        .filter_map(|&path| {
            CredentialFile::at(
                path.as_str(),
                crate::labels::lexical_path::PathIdentity::new(
                    platform,
                    case_rules.get(path).copied().flatten(),
                ),
            )
            .map(|format| (path, format))
        })
        .take(MAX_FILES)
        .collect()
}
