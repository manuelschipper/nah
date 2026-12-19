//! Runs a corpus decision on a thread with the stack production gives it.

use nah_cli::ANALYSIS_STACK_BYTES;

/// Runs on the same stack size as Nah's command thread, sized for the
/// engine's nesting budget. A panic in `decide` resumes on the caller.
pub(crate) fn on_production_decision_stack<R: Send>(decide: impl FnOnce() -> R + Send) -> R {
    std::thread::scope(|scope| {
        let decision = std::thread::Builder::new()
            .name("corpus-decision".to_owned())
            .stack_size(ANALYSIS_STACK_BYTES)
            .spawn_scoped(scope, decide)
            .expect("Corpus decision thread failed to start");
        decision
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}
