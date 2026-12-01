use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use effinterp_engine::{AnalysisStats, Engine, EngineError};
use effinterp_proto::Subject;

use super::source_resolver::RepoResolver;
use super::{AnalyzedEntrypoint, CrawlLimits, EntrypointOutcome, IndexBudget, RepositoryLimits};
use crate::compose::{Composition, compose_with_package_init};
use crate::discover::{Entrypoint, subject_cwd};
use crate::module::ModuleRegistry;
use crate::snapshot::InputRecord;

/// Persisted in place of a panic payload: the payload is unstable and can carry
/// source-derived text, so only this stable code reaches the snapshot.
pub const ANALYSIS_PANIC_ERROR: &str = "internal_error: analysis panicked";

/// The engine used for repository analysis: builtin models plus a resolver
/// serving repo files.
pub(super) fn repo_engine(
    root: &Path,
    limits: &CrawlLimits,
    manifest: &[InputRecord],
    analysis_limits: effinterp_proto::Limits,
) -> Engine {
    // The map comes from `repo_analysis_limits`, i.e. the engine's own
    // defaults with one override, so it is always a complete limits map.
    Engine::with_limits(analysis_limits)
        .map(|engine| engine.with_causality_detail(true))
        .expect("repo analysis limits are the engine defaults")
        .with_resolver(Box::new(RepoResolver {
            root: root.to_path_buf(),
            max_file_bytes: limits.max_file_bytes,
            admitted: manifest.iter().map(|input| input.path.clone()).collect(),
        }))
}

/// Recover the engine's analyzer and model-set identity from a trivial plan.
pub(super) fn engine_identity(engine: &Engine) -> (String, String) {
    let probe = engine
        .analyze(&Subject::Exec {
            argv: vec!["true".to_string()],
            cwd: None,
            context: Default::default(),
        })
        .expect("probe analysis cannot fail");
    (probe.analysis.engine_version, probe.analysis.model_set)
}

/// Charge each plan and then its cross-file composition before proceeding
/// to the next entrypoint. The caller supplies entrypoints sorted by ID.
pub(super) fn analyze_index_entrypoints(
    discovered: Vec<Entrypoint>,
    engine: &Engine,
    registry: &ModuleRegistry,
    limits: RepositoryLimits,
    budget: &mut IndexBudget,
) -> (Vec<AnalyzedEntrypoint>, BTreeMap<String, Arc<Composition>>) {
    let mut entrypoints = Vec::new();
    let mut composed = BTreeMap::new();
    let mut saturated = budget.saturated;
    for entrypoint in discovered {
        let outcome = if let Some(limit) = saturated {
            EntrypointOutcome::LimitReached {
                limit: limit.to_string(),
            }
        } else {
            let (outcome, stats) = analyze_entrypoint(engine, &entrypoint);
            let plan_bytes = match &outcome {
                EntrypointOutcome::Analyzed { plan } => {
                    effinterp_proto::canonical_json(plan).len() as u64
                }
                EntrypointOutcome::Failed { .. } | EntrypointOutcome::LimitReached { .. } => 0,
            };
            match budget.charge(stats.steps, plan_bytes) {
                Ok(()) => outcome,
                Err(limit) => {
                    saturated = Some(limit);
                    EntrypointOutcome::LimitReached {
                        limit: limit.to_string(),
                    }
                }
            }
        };
        let mut analyzed = AnalyzedEntrypoint {
            entrypoint,
            outcome,
        };
        if analyzed.plan().is_some() {
            composed.extend(compose_all(
                std::slice::from_mut(&mut analyzed),
                registry,
                limits,
                budget,
            ));
            saturated = budget.saturated;
        }
        entrypoints.push(analyzed);
    }
    (entrypoints, composed)
}

/// Compose cross-file effects for every entrypoint whose source file is in the
/// registry, returning a map from entrypoint id to its composition.
fn compose_all(
    entrypoints: &mut [AnalyzedEntrypoint],
    registry: &ModuleRegistry,
    limits: RepositoryLimits,
    budget: &mut IndexBudget,
) -> BTreeMap<String, Arc<Composition>> {
    let mut composed = BTreeMap::new();
    let mut saturated = budget.saturated;
    for analyzed in entrypoints.iter_mut() {
        if let Some(limit) = saturated {
            analyzed.outcome = EntrypointOutcome::LimitReached {
                limit: limit.to_string(),
            };
            continue;
        }
        if matches!(analyzed.outcome, EntrypointOutcome::LimitReached { .. }) {
            continue;
        }
        if analyzed.plan().is_none() {
            continue;
        }
        let file = &analyzed.entrypoint.source_file;
        if let Some(module) = registry.files.get(file) {
            let c = compose_with_package_init(
                registry,
                module,
                analyzed.entrypoint.entry_function.as_deref(),
                analyzed.entrypoint.registration.as_ref(),
                &analyzed.entrypoint.package_inits,
                limits,
            );
            let retain =
                !c.effects.is_empty() || !c.boundaries.is_empty() || !c.resolved_calls.is_empty();
            let retained_bytes = if retain { c.retained_bytes() } else { 0 };
            match budget.charge(c.budget.steps, retained_bytes) {
                Ok(()) => {
                    if retain {
                        composed.insert(analyzed.entrypoint.id.clone(), Arc::new(c));
                    }
                }
                Err(limit) => {
                    saturated = Some(limit);
                    analyzed.outcome = EntrypointOutcome::LimitReached {
                        limit: limit.to_string(),
                    };
                }
            }
        }
    }
    composed
}

/// Analyze one entrypoint's subject, mapping embedded package-script spans
/// back to host-file byte offsets.
pub(super) fn analyze_entrypoint(
    engine: &Engine,
    entrypoint: &Entrypoint,
) -> (EntrypointOutcome, AnalysisStats) {
    match contain_analysis(|| {
        if let Some(registration) = &entrypoint.registration {
            return engine.analyze_registration_initialization(
                &entrypoint.subject,
                entrypoint.source_cwd.as_deref(),
                registration,
            );
        }
        engine.analyze_file_cwds_with_stats(
            &entrypoint.subject,
            entrypoint.source_cwd.as_deref(),
            subject_cwd(&entrypoint.subject),
            matches!(
                entrypoint.evidence.kind,
                crate::discover::EntrypointKind::ShellFile
                    | crate::discover::EntrypointKind::ShebangFile
            )
            .then_some(entrypoint.source_file.as_str()),
        )
    }) {
        Ok((mut plan, stats)) => {
            if let Some(map) = &entrypoint.span_map {
                crate::discover::remap_spans(&mut plan, map);
            }
            (
                EntrypointOutcome::Analyzed {
                    plan: Box::new(plan),
                },
                stats,
            )
        }
        Err(error) => (
            EntrypointOutcome::Failed { error },
            AnalysisStats::default(),
        ),
    }
}

/// Run one entrypoint analysis so that neither a typed engine failure nor a
/// panic escapes: both become that entrypoint's failure text.
fn contain_analysis<T>(analyze: impl FnOnce() -> Result<T, EngineError>) -> Result<T, String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(analyze)) {
        Ok(Ok(plan)) => Ok(plan),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err(ANALYSIS_PANIC_ERROR.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analysis_panics_are_contained() {
        assert_eq!(
            contain_analysis::<()>(|| panic!("boom")),
            Err(ANALYSIS_PANIC_ERROR.to_string())
        );
    }

    #[test]
    fn engine_errors_are_contained() {
        let error = EngineError::EmptyArgv;
        assert_eq!(
            contain_analysis::<()>(|| Err(error.clone())),
            Err(error.to_string())
        );
    }
}
