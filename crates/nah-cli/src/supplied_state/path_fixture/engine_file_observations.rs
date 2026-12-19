use std::collections::BTreeMap;

use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::effinterp_proto;
use nah_proto::labels::lexical_path::same_path;
use nah_proto::observation::PathKind;

use super::PathFixture;

/// Source admission gets only aliases that are absolute on the fixture's platform.
pub(in crate::supplied_state) fn fixture_source_observations(
    paths: &[PathFixture],
    cwd: &str,
    home: &AbsolutePath,
    platform: Platform,
) -> Result<crate::DeclaredSourceObservations, String> {
    use crate::DeclaredSource;

    let mut declared = BTreeMap::new();
    let mut listings = BTreeMap::new();
    let mut realpaths = BTreeMap::new();
    // Absolute on the fixture's platform, not the replaying host's: a
    // Linux fixture's `/work/...` names no drive, so Windows would call it
    // relative and serve none of its bytes.
    let absolute = |alias: &str| AbsolutePath::new(platform, alias).is_ok();
    for path in paths {
        for alias in [&path.requested, &path.resolved] {
            if absolute(alias) {
                realpaths.insert(
                    alias.clone(),
                    path.realpath
                        .clone()
                        .unwrap_or_else(|| path.resolved.clone()),
                );
            }
        }
        let source = match (path.kind, &path.contents) {
            (PathKind::Missing, _) => continue,
            (PathKind::File, Some(contents)) => {
                DeclaredSource::Contents(contents.clone().into_bytes())
            }
            (PathKind::File, None) if path.oversize => DeclaredSource::TooLarge,
            (PathKind::Directory, _) => DeclaredSource::NotAFile,
            // The path exists, so it is not missing; its bytes are simply
            // undeclared, and unproven bytes are never served as empty ones.
            _ => DeclaredSource::Unreadable,
        };
        let entries = path.listed_entries();
        for alias in [&path.requested, &path.resolved] {
            if absolute(alias) {
                declared.insert(alias.clone(), source.clone());
                if let Some(entries) = &entries {
                    listings.insert(alias.clone(), entries.clone());
                }
            }
        }
    }
    Ok(crate::DeclaredSourceObservations::new(
        platform,
        AbsolutePath::new(platform, cwd).map_err(|error| error.to_string())?,
        home.clone(),
        declared,
        listings,
        realpaths,
    ))
}

/// Engine path metadata is available independently of source admission.
pub(in crate::supplied_state) struct FixtureFileObservations {
    pub(in crate::supplied_state) platform: Platform,
    pub(in crate::supplied_state) paths: Vec<PathFixture>,
    pub(in crate::supplied_state) stand_in: bool,
}

impl crate::ObservationResolver for FixtureFileObservations {
    fn observe(
        &self,
        query: &effinterp_proto::ObservationQuery,
        budget: crate::ObservationBudget,
    ) -> effinterp_proto::ObservationOutcome {
        if !effinterp_proto::valid_observation_query(query) {
            return effinterp_proto::ObservationOutcome::Refused(
                effinterp_proto::ObservationRefusal::Invalid,
            );
        }
        if budget.expired {
            return effinterp_proto::ObservationOutcome::Refused(
                effinterp_proto::ObservationRefusal::Limit {
                    limit: "invocation_deadline".into(),
                },
            );
        }
        let (effinterp_proto::ObservationQuery::Path { path }
        | effinterp_proto::ObservationQuery::Listing { path, .. }) = query;
        let Some(entry) = self.paths.iter().find(|entry| {
            // A Windows PATH query may spell either separator and a
            // different case from the fixture's recorded entry.
            [&entry.requested, &entry.resolved]
                .into_iter()
                .any(|declared| {
                    declared == path
                        || (self.stand_in || self.platform == Platform::Windows)
                            && entry.folds_case != Some(false)
                            && same_path(declared, path, self.platform)
                })
        }) else {
            return effinterp_proto::ObservationOutcome::Refused(
                effinterp_proto::ObservationRefusal::Unobserved,
            );
        };
        if let effinterp_proto::ObservationQuery::Listing { depth, .. } = query {
            return entry.listing(*depth, &self.paths);
        }
        let missing = entry.kind == PathKind::Missing;
        if missing == entry.exists {
            return effinterp_proto::ObservationOutcome::Refused(
                effinterp_proto::ObservationRefusal::Invalid,
            );
        }
        let kind = |kind| match kind {
            PathKind::Missing => effinterp_proto::PathKind::Missing,
            PathKind::File => effinterp_proto::PathKind::File,
            PathKind::Directory => effinterp_proto::PathKind::Directory,
            PathKind::Symlink => effinterp_proto::PathKind::Symlink,
            PathKind::Fifo => effinterp_proto::PathKind::Fifo,
            PathKind::Other => effinterp_proto::PathKind::Other,
        };
        let followed = if missing {
            // Absence is proven, but the identity a lookup lands on through
            // the parent is a fact of its own; a lexical spelling cannot
            // supply it.
            match &entry.followed {
                Some(followed) => effinterp_proto::Fact::Known(effinterp_proto::PathTarget {
                    path: followed.clone(),
                    kind: effinterp_proto::Fact::Known(effinterp_proto::PathKind::Missing),
                }),
                None => effinterp_proto::Fact::Unavailable(
                    effinterp_proto::ObservationRefusal::Unsupported,
                ),
            }
        } else if let Some(realpath) = &entry.realpath {
            effinterp_proto::Fact::Known(effinterp_proto::PathTarget {
                path: realpath.clone(),
                kind: if entry.kind == PathKind::Symlink {
                    entry.target_kind.map(kind).map_or(
                        effinterp_proto::Fact::Unavailable(
                            effinterp_proto::ObservationRefusal::Unobserved,
                        ),
                        effinterp_proto::Fact::Known,
                    )
                } else {
                    effinterp_proto::Fact::Known(kind(entry.kind))
                },
            })
        } else {
            effinterp_proto::Fact::Unavailable(effinterp_proto::ObservationRefusal::Unobserved)
        };
        effinterp_proto::ObservationOutcome::Path(effinterp_proto::PathFact {
            entry: entry.resolved.clone(),
            kind: kind(entry.kind),
            followed,
            link_text: entry.link_text.clone(),
            executable: entry.executable,
            folds_case: entry.folds_case,
        })
    }
}

/// The existing entries a fixture declares strictly beneath `directory`,
/// each spelled as one path below it, with its kind.
fn declared_beneath<'a>(
    directory: &str,
    declared: impl Iterator<Item = (bool, PathKind, &'a str)>,
) -> impl Iterator<Item = (&'a str, PathKind)> {
    let bytes = directory.as_bytes();
    let windows = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let directory = if windows {
        directory.replace('\\', "/")
    } else {
        directory.to_owned()
    };
    let prefix = format!("{}/", directory.trim_end_matches('/'));
    declared.filter_map(move |(exists, kind, path)| {
        let folded;
        let candidate = if windows {
            folded = path.replace('\\', "/");
            folded.as_str()
        } else {
            path
        };
        let below = candidate.strip_prefix(&prefix)?;
        (exists
            && kind != PathKind::Missing
            && below
                .split('/')
                .all(|name| !name.is_empty() && name != "." && name != ".."))
        .then_some((path, kind))
    })
}

impl PathFixture {
    /// The engine's listing of this directory, as the descendant snapshot
    /// answers it: an undeclared inventory holds the existing entries the
    /// fixture declares beneath the directory, and one that is incomplete,
    /// leaves an entry unlisted or went through a link is refused, since the
    /// fixture cannot say what else the directory holds.
    fn listing(
        &self,
        depth: Option<u32>,
        declared: &[PathFixture],
    ) -> effinterp_proto::ObservationOutcome {
        use effinterp_proto::{ListingFact, ObservationOutcome, ObservationRefusal};
        let directory = match (self.kind, self.target_kind, &self.realpath) {
            (PathKind::Directory, _, Some(realpath))
            | (PathKind::Symlink, Some(PathKind::Directory), Some(realpath)) => realpath,
            (_, _, None) => return ObservationOutcome::Refused(ObservationRefusal::Unobserved),
            _ => return ObservationOutcome::Refused(ObservationRefusal::Unsupported),
        };
        if self.descendants_incomplete || self.descendants_unlisted || !self.links.is_empty() {
            return ObservationOutcome::Refused(ObservationRefusal::Unobserved);
        }
        let listing = match &self.descendants {
            Some(descendants) => {
                ListingFact::of_files(directory, descendants.iter().map(String::as_str), depth)
            }
            None => ListingFact::of_entries(
                directory,
                declared_beneath(
                    directory,
                    declared
                        .iter()
                        .map(|path| (path.exists, path.kind, path.resolved.as_str())),
                )
                .map(|(path, kind)| {
                    (
                        path,
                        match kind {
                            PathKind::Directory => effinterp_proto::PathKind::Directory,
                            PathKind::Symlink => effinterp_proto::PathKind::Symlink,
                            PathKind::Fifo => effinterp_proto::PathKind::Fifo,
                            PathKind::Missing | PathKind::File => effinterp_proto::PathKind::File,
                            PathKind::Other => effinterp_proto::PathKind::Other,
                        },
                    )
                }),
                depth,
            ),
        };
        listing.map_or(
            ObservationOutcome::Refused(ObservationRefusal::Invalid),
            ObservationOutcome::Listing,
        )
    }
}
