use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use nah_proto::effinterp_proto;

/// One question the supplied state could not answer.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
pub(crate) struct UnobservedQuestion {
    pub(super) question: &'static str,
    pub(super) subject: String,
    pub(super) by: &'static str,
}

/// Unobserved questions are deduplicated and returned in stable order.
pub(super) type UnobservedLog = Arc<Mutex<BTreeSet<UnobservedQuestion>>>;

/// Records the question under the step that asked it.
pub(super) fn record_unobserved(
    log: &UnobservedLog,
    question: &'static str,
    subject: &str,
    by: &'static str,
) {
    log.lock()
        .expect("the unobserved log is never poisoned")
        .insert(UnobservedQuestion {
            question,
            subject: subject.to_owned(),
            by,
        });
}

/// Drains the questions at the end of a call or result.
pub(super) fn take_unobserved(log: &UnobservedLog) -> Vec<UnobservedQuestion> {
    std::mem::take(&mut *log.lock().expect("the unobserved log is never poisoned"))
        .into_iter()
        .collect()
}

/// The engine's observation resolver over supplied state, noting each path
/// it cannot answer.
pub(super) struct ReplayObservationResolver {
    pub(super) inner: Arc<dyn crate::ObservationResolver>,
    pub(super) log: UnobservedLog,
}

impl crate::ObservationResolver for ReplayObservationResolver {
    fn observe(
        &self,
        query: &effinterp_proto::ObservationQuery,
        budget: crate::ObservationBudget,
    ) -> effinterp_proto::ObservationOutcome {
        let outcome = self.inner.observe(query, budget);
        let (effinterp_proto::ObservationQuery::Path { path }
        | effinterp_proto::ObservationQuery::Listing { path, .. }) = query;
        match &outcome {
            effinterp_proto::ObservationOutcome::Refused(
                effinterp_proto::ObservationRefusal::Unobserved,
            ) => record_unobserved(&self.log, "path", path, "decision"),
            // A declared path whose identity through its links, or what that
            // identity is, the state leaves out.
            effinterp_proto::ObservationOutcome::Path(fact)
                if matches!(
                    &fact.followed,
                    effinterp_proto::Fact::Unavailable(_)
                        | effinterp_proto::Fact::Known(effinterp_proto::PathTarget {
                            kind: effinterp_proto::Fact::Unavailable(_),
                            ..
                        })
                ) =>
            {
                record_unobserved(&self.log, "followed", path, "decision");
            }
            _ => {}
        }
        outcome
    }
}
