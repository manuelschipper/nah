//! Bounded source regions that associate source conditions with enclosed spans.

use effinterp_proto::{
    ByteSpan, Condition, ConditionAtom, ConditionEvidence, ConditionKind, ConditionOrigin,
};

use crate::condition_budget::ConditionReservation;

/// Bounded source regions used by walkers whose AST nodes have no parent links.
#[derive(Default)]
pub(crate) struct GuardRegions {
    regions: Vec<(ByteSpan, Condition)>,
    saturated: bool,
    source_digest: Option<String>,
    reservation: Option<ConditionReservation>,
}

impl GuardRegions {
    fn charge(&mut self, steps: u64, bytes: u64) -> bool {
        self.reservation
            .get_or_insert_with(ConditionReservation::current)
            .charge(steps, bytes)
    }

    pub(crate) fn widen(&mut self) {
        self.saturated = true;
    }
    pub(crate) fn add_unknown(&mut self, region: ByteSpan) {
        if self.charge(1, 64) {
            self.regions.push((region, Condition::Widened));
        } else {
            self.widen();
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add(
        &mut self,
        source: &str,
        origin: ByteSpan,
        region: ByteSpan,
        kind: ConditionKind,
        arm: u32,
        arms: u32,
        boolean: bool,
    ) {
        if self.saturated || !self.charge(1, 0) {
            self.widen();
            return;
        }
        let digest = self.source_digest.get_or_insert_with(|| {
            effinterp_proto::stable_hash(effinterp_proto::CONDITION_SOURCE_HASH_DOMAIN, &source)
        });
        let excerpt = source
            .get(origin.start as usize..origin.end as usize)
            .map(|text| {
                let mut end = text.len().min(effinterp_proto::MAX_CONDITION_EXCERPT_BYTES);
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                text[..end].to_string()
            });
        let condition = Condition::atom(ConditionAtom {
            origin: ConditionOrigin {
                source_digest: digest.clone(),
                span: origin,
                kind,
                ordinal: origin.start,
                call_instance: None,
            },
            arm,
            arms,
            exhaustive: true,
            polarity: boolean.then_some(arm == 0),
            evidence: ConditionEvidence::Source {
                path: None,
                excerpt,
            },
        });
        if !self.charge(0, 32 + condition.retained_bytes()) {
            self.widen();
            return;
        }
        self.regions.push((region, condition));
    }

    pub(crate) fn at(&self, span: ByteSpan) -> Option<Condition> {
        if self.saturated {
            return Some(Condition::Widened);
        }
        let mut scratch = ConditionReservation::current();
        let mut terms = Vec::new();
        for (region, condition) in &self.regions {
            if !scratch.charge(1, 0) {
                return Some(Condition::Widened);
            }
            if region.start <= span.start && span.end <= region.end {
                // Prepay the clone and structural identity used by canonical composition.
                if !scratch.charge(0, 2 * condition.retained_bytes()) {
                    return Some(Condition::Widened);
                }
                terms.push(condition);
                if terms.len() >= effinterp_proto::MAX_CONDITION_NODES {
                    return Some(Condition::Widened);
                }
            }
        }
        Condition::compose(terms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::condition_budget::enter_budget;
    use std::rc::Rc;

    #[test]
    fn guard_regions_release_scratch_and_retained_evidence() {
        let limits = crate::limits::AnalysisLimits {
            max_analysis_bytes: 2048,
            ..Default::default()
        };
        let budget = Rc::new(crate::nest::Budget::new(&limits));
        let scope = enter_budget(budget.clone());
        let mut regions = GuardRegions::default();
        let span = ByteSpan { start: 0, end: 4 };
        regions.add("flag", span, span, ConditionKind::Branch, 0, 2, true);
        let retained = budget.retained_bytes();
        assert!(retained > 0);
        for _ in 0..100 {
            assert!(!regions.at(span).unwrap().is_widened());
            assert_eq!(budget.retained_bytes(), retained);
        }
        assert!(budget.steps() >= 101);

        // Live scratch still competes with retained evidence for the byte cap.
        let mut scratch = ConditionReservation::new(budget.clone());
        assert!(scratch.charge(0, limits.max_analysis_bytes - retained));
        assert!(regions.at(span).unwrap().is_widened());
        drop(scratch);
        assert!(!regions.at(span).unwrap().is_widened());

        // A region owner releases its original budget even outside its scope.
        drop(scope);
        drop(regions);
        assert_eq!(budget.retained_bytes(), 0);
    }
}
