use super::function::{enter_function, enter_function_with_assurance};
use super::{CompositionWalk, ReceiverContext};
use crate::linker::Resolution;
use crate::module::ModuleFile;
use effinterp_engine::CallEdge;

/// Enter local or imported callback arguments of external or unresolved calls
/// as optional effects. Lifecycle registrations and escaped callbacks have their own evidence.
pub(super) fn enter_callback_arguments(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
) {
    if edge.lifecycle_registration || walk.registry.linker(importer.lang).callbacks_escape() {
        return;
    }
    // The callee decides whether and how often a callback runs.
    let required = std::mem::replace(&mut walk.out.required, false);
    follow_callback_arguments(walk, importer, edge);
    walk.out.required = required;
}

fn follow_callback_arguments(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
) {
    // Direct callback passing (`asyncio.run(main)`, `atexit.register(f)`)
    // is invoked by the callee itself. Registrars are handled in resolve_call_edge.
    for (_, callback) in edge.callback_arguments() {
        if importer.function(callback).is_some() {
            let cb_edge = CallEdge {
                callee: callback.to_string(),
                ..Default::default()
            };
            enter_function(
                walk,
                importer,
                importer,
                callback,
                &cb_edge,
                ReceiverContext::default(),
                false,
            );
            continue;
        }
        // A name imported from another file (`cli.action(init)` where `init`
        // is `import { init } from './commands'`): enter that function.
        let Resolution::Targets(targets) =
            walk.registry
                .linker(importer.lang)
                .resolve_callee(walk.registry, importer, callback)
        else {
            continue;
        };
        for (target, function, assurance) in targets {
            if target.function(&function).is_none() {
                continue;
            }
            let cb_edge = CallEdge {
                callee: function.clone(),
                ..Default::default()
            };
            enter_function_with_assurance(
                walk,
                importer,
                (target, &function),
                &cb_edge,
                ReceiverContext::default(),
                assurance,
                false,
            );
        }
    }
}
