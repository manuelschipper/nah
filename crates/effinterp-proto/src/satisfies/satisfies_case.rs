use super::{Match, MatchReason, RELATION_BYTE_LIMIT, RelationRequest};
use serde::{Deserialize, Serialize};

pub const SATISFIES_CASE_SCHEMA_V1: &str = "effinterp/satisfies-case/v1";

/// A satisfies case replays a resource relation and compares the full match,
/// including its proof steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SatisfiesCase {
    pub schema: String,
    pub id: String,
    pub request: RelationRequest,
    pub expected: Match,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation: Option<String>,
}
impl SatisfiesCase {
    pub fn replay(&self) -> Result<(), String> {
        if self.schema != SATISFIES_CASE_SCHEMA_V1 || self.id.is_empty() {
            return Err("invalid satisfies case identity".into());
        }
        if self.request.validate() == Err(MatchReason::InvalidInput) {
            return Err("invalid relation input".into());
        }
        let actual = self.request.evaluate();
        if matches!(
            actual,
            Match::Indeterminate {
                reason: MatchReason::InvalidInput
            }
        ) {
            return Err("invalid relation input".into());
        }
        if actual != self.expected {
            return Err(format!("expected {:?}, got {actual:?}", self.expected));
        }
        Ok(())
    }
    pub fn from_canonical_json(input: &str) -> Result<Self, String> {
        if input.len() > RELATION_BYTE_LIMIT {
            return Err("relation input limit".into());
        }
        crate::canonical::reject_duplicate_keys(input).map_err(|e| e.to_string())?;
        let case: Self = serde_json::from_str(input).map_err(|e| e.to_string())?;
        case.replay()?;
        if crate::canonical_json(&case) != input {
            return Err("noncanonical satisfies case".into());
        }
        Ok(case)
    }
}
