use effinterp_proto::Condition;

use super::PlanBuilder;

impl PlanBuilder {
    /// Only the analyzed shell or source subject's own outermost callable
    /// publishes required effects; everything else reports to its launcher.
    pub(crate) fn control_allow_roots(&mut self) {
        self.control.allow_roots();
    }

    /// Begin walking a callable whose syntax `build` turns into a graph over
    /// spans of `source`. Capture frames collect summary slots instead of
    /// plan slots.
    pub(crate) fn control_enter(
        &mut self,
        source: &str,
        capture: bool,
        build: impl FnOnce(&mut crate::control_flow::ControlGraph),
    ) {
        let execution = self.current_execution();
        let depth = self.execution_stack.len();
        let budget = self.budget.clone();
        let caps = self.control_caps();
        let effects = self.effects.len();
        self.control.enter(
            source,
            capture,
            execution,
            depth,
            effects,
            Some(budget),
            caps,
            build,
        );
    }

    /// Finish the innermost callable. The analyzed subject's own frame marks
    /// its proven effects required before their identities are derived.
    pub(crate) fn control_leave(&mut self) -> Option<crate::control_flow::FinishedControlFrame> {
        let finished = self.control.leave(self.effects.len())?;
        if let Some(limit) = finished.refused {
            self.note_control_saturated(limit);
        }
        for slot in &finished.promote {
            if let Some(effect) = self.effects.get_mut(*slot as usize)
                && !effect.condition.as_ref().is_some_and(Condition::is_widened)
            {
                effect.modality = effinterp_proto::Modality::MustOnSuccess;
            }
        }
        Some(finished)
    }

    pub(crate) fn control_site(
        &mut self,
        source: &str,
        capture: bool,
        span: crate::control_flow::Span,
        facts: crate::control_flow::SiteFacts,
    ) {
        self.control.register(source, capture, span, facts);
    }

    /// Modeled occurrences in `range` that belong to the innermost callable.
    pub(crate) fn control_own_effects(
        &self,
        range: std::ops::Range<usize>,
    ) -> Vec<crate::control_flow::ControlFact> {
        self.control.own_effects(range)
    }

    pub(crate) fn control_registered(&self) -> usize {
        self.control.registered()
    }

    /// Register a construct's facts minus those its nested constructs claimed.
    pub(crate) fn control_site_since(
        &mut self,
        source: &str,
        capture: bool,
        span: crate::control_flow::Span,
        since: usize,
        facts: crate::control_flow::SiteFacts,
    ) {
        self.control
            .register_since(source, capture, span, since, facts);
    }

    /// Forget runtimes launched before the construct about to run.
    pub(crate) fn control_mark(&mut self) {
        self.control.mark();
    }

    /// Success facts of the one runtime the construct just launched.
    pub(crate) fn control_launched(&mut self) -> Vec<crate::control_flow::ControlFact> {
        self.control.launched(&self.execution_edges)
    }

    pub(crate) fn control_widen(&mut self) {
        self.control.widen();
    }
}
