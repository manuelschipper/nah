use nah_proto::observation::{
    ObservationFact, ObservationQuery, ObservationRequest, ObservationValue, Observed, PathKind,
};

use super::ObservationFixture;

impl ObservationFixture {
    /// Credential file labels use recorded bytes from candidates named by fulfilled path and Git facts.
    pub(in crate::supplied_state) fn append_fixture_credential_files(
        &self,
        request: &ObservationRequest,
        facts: &mut Vec<ObservationFact>,
    ) -> Result<(), String> {
        for query in request.queries() {
            let ObservationQuery::CredentialFiles { paths, files, .. } = query else {
                continue;
            };
            let labels = nah_proto::observation::credential_file_candidates(
                facts,
                paths,
                files,
                self.platform,
            )
            .into_iter()
            .filter_map(|(path, format)| {
                let declared = self
                    .paths
                    .iter()
                    .find(|entry| entry.resolved == path.as_str())?;
                let source = if declared.kind == PathKind::Symlink {
                    self.paths.iter().find(|entry| {
                        Some(entry.resolved.as_str()) == declared.realpath.as_deref()
                    })?
                } else {
                    declared
                };
                let label = format.sensitivity(source.contents.as_deref()?.as_bytes())?;
                Some((path.clone(), label))
            })
            .collect();
            facts.push(
                ObservationFact::new(query.clone(), ObservationValue::CredentialFiles { labels })
                    .map_err(|err| format!("fixture fact: {err:?}"))?,
            );
        }
        Ok(())
    }

    /// Non-matching paths come from an answered descendant snapshot and the
    /// bytes the fixture supplies for its files, wherever they lie.
    pub(in crate::supplied_state) fn append_fixture_grep_non_matching(
        &self,
        request: &ObservationRequest,
        facts: &mut Vec<ObservationFact>,
    ) -> Result<(), String> {
        for query in request.queries() {
            if let ObservationQuery::GrepNonMatching {
                path_key, search, ..
            } = query
            {
                let paths = facts
                    .iter()
                    .find_map(|fact| match fact.value() {
                        ObservationValue::Path {
                            observed: Observed::Ok { value },
                        } if fact.query().key() == path_key => value.descendants(),
                        _ => None,
                    })
                    .map(|snapshot| {
                        search.non_matching_paths(snapshot, self.platform, |path| {
                            let file = self
                                .paths
                                .iter()
                                .find(|file| file.resolved == path.as_str())?;
                            let canonical = file.realpath.as_deref().unwrap_or(&file.resolved);
                            self.paths
                                .iter()
                                .find(|file| file.resolved == canonical)
                                .and_then(|file| file.contents.as_ref())
                                .map(|contents| contents.as_bytes().to_vec())
                        })
                    })
                    .unwrap_or_default();
                facts.push(
                    ObservationFact::new(
                        query.clone(),
                        ObservationValue::GrepNonMatching { paths },
                    )
                    .map_err(|error| error.to_string())?,
                );
            }
        }
        Ok(())
    }
}
