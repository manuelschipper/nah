use std::collections::{BTreeMap, BTreeSet};

use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::labels::dependency::{Ecosystem, Manifest, normalized_name, one_edit_apart};
use nah_proto::labels::{lexical_path::same_path, lexically_contains};
use nah_proto::observation::{ObservationFailure, Observed, PathKind};
use serde::Deserialize;

use super::ObservationFixture;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InstalledPackagesFixture {
    directory: String,
    ecosystem: nah_proto::labels::dependency::Ecosystem,
    packages: BTreeMap<String, BTreeSet<String>>,
}

impl ObservationFixture {
    /// Whether the supplied manifests for this install directly name the package.
    pub fn package_declared(&self, cwd: &str, ecosystem: Ecosystem, name: &str) -> Option<bool> {
        let root = self
            .project_roots()
            .filter(|root| lexically_contains(root, cwd, self.platform))
            .max_by_key(|root| root.len());
        let separator = |c| c == '/' || self.platform == Platform::Windows && c == '\\';
        let in_scope = |path: &str| {
            path.rsplit_once(separator).is_some_and(|(parent, _)| {
                let parent = if parent.is_empty() { "/" } else { parent };
                same_path(parent, cwd, self.platform)
                    || root.is_some_and(|root| same_path(parent, root, self.platform))
            })
        };
        let mut read = false;
        let mut incomplete = false;
        for entry in &self.paths {
            if !entry.exists || !in_scope(&entry.requested) && !in_scope(&entry.resolved) {
                continue;
            }
            let Some(manifest) = Manifest::of_path(&entry.requested) else {
                continue;
            };
            if (manifest == Manifest::PackageJson) != (ecosystem == Ecosystem::Node) {
                continue;
            }
            let Some((content, requirements)) = entry
                .contents
                .as_deref()
                .filter(|_| entry.kind == PathKind::File && !entry.oversize)
                .and_then(|content| Some((content, manifest.observed_declarations(content)?)))
            else {
                incomplete = true;
                continue;
            };
            if requirements
                .iter()
                .any(|requirement| requirement.name == name)
            {
                return Some(true);
            }
            read = true;
            if manifest == Manifest::Requirements
                && content.lines().any(|line| {
                    let line = line.trim_start();
                    line.starts_with("-r") || line.starts_with("--requirement")
                })
            {
                incomplete = true;
            }
        }
        (read && !incomplete).then_some(false)
    }

    /// Matches only requested packages and normalized names one edit away.
    pub(super) fn observe_fixture_installed_packages(
        &self,
        directory: &AbsolutePath,
        ecosystem: &Ecosystem,
        names: &BTreeSet<String>,
    ) -> Observed<BTreeMap<String, BTreeSet<String>>> {
        match self.installed_packages.iter().find(|fixture| {
            same_path(&fixture.directory, directory.as_str(), self.platform)
                && fixture.ecosystem == *ecosystem
        }) {
            // As the host observer answers: only the packages
            // named, or one edit from a name, asked about.
            Some(fixture) => {
                let mut value: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
                for (spelling, versions) in &fixture.packages {
                    let name = normalized_name(*ecosystem, spelling);
                    if names
                        .iter()
                        .any(|asked| asked == &name || one_edit_apart(asked, &name))
                    {
                        value
                            .entry(name)
                            .or_default()
                            .extend(versions.iter().cloned());
                    }
                }
                Observed::Ok { value }
            }
            None => Observed::Error {
                error: ObservationFailure::Unavailable,
            },
        }
    }
}
